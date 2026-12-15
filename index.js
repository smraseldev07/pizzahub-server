import express from "express";
import cors from "cors";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import "dotenv/config";
import multer from "multer";
import Stripe from "stripe";
import { ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { toNodeHandler } from "better-auth/node";
import { auth } from "./auth.js";
import { getDb } from "./db.js";

const app = express();
const port = process.env.PORT || 8000;
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/$/, "");
const AUTH_BASE_URL = (
  process.env.BETTER_AUTH_URL || `http://localhost:${port}`
).replace(/\/$/, "");

const db = await getDb();
const users = db.collection("user"); // Better Auth user collection
const productsCol = db.collection("products");
const ordersCol = db.collection("orders");
const paymentsCol = db.collection("payments");
const eventsCol = db.collection("events");
const joinedCol = db.collection("joined");

await Promise.allSettled([
  paymentsCol.createIndex({ stripeCheckoutSessionId: 1 }, { unique: true }),
  paymentsCol.createIndex({ userId: 1, createdAt: -1 }),
  productsCol.createIndex({ vendorId: 1, status: 1, createdAt: -1 }),
  productsCol.createIndex({ status: 1, category: 1, createdAt: -1 }),
  ordersCol.createIndex({ customerId: 1, createdAt: -1 }),
  ordersCol.createIndex({ vendorId: 1, createdAt: -1 }),
  ordersCol.createIndex({ status: 1, createdAt: -1 }),
  users.createIndex({ email: 1 }, { unique: false }),
]);

// ---------------------------------------------------------------------------
// CORS + Better Auth (mounted BEFORE express.json so the raw body is intact)
// ---------------------------------------------------------------------------
app.use(
  cors({
    origin: "*",
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders:  ["Content-Type", "Authorization"],
    credentials:true ,
  })
);
app.use("/api/auth", toNodeHandler(auth));
app.use(express.json());

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const ROLES = ["user", "vendor", "admin"];
const CATEGORIES = ["Pizza", "Sides"];

function fail(res, status, message) {
  return res.status(status).json({ message });
}

function escapeRegex(s) {
  return String(s ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parsePaging(req, defaultLimit = 12) {
  const page = Math.max(1, parseInt(req.query.page ?? "1", 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit ?? String(defaultLimit), 10) || defaultLimit));
  return { page, limit, skip: (page - 1) * limit };
}

function pagingMeta(total, page, limit) {
  return { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) };
}

/** Whitelisted public shape of a Better Auth user document. Never leaks
 *  password/token fields. Missing role/premium (legacy docs) default
 *  to "user" / false. */
function serializeUser(u) {
  if (!u) return null;
  return {
    id: String(u._id),
    name: u.name ?? "",
    email: u.email ?? "",
    image: u.image ?? null,
    emailVerified: Boolean(u.emailVerified),
    role: ROLES.includes(u.role) ? u.role : "user",
    premium: u.premium === true,
    premiumActivatedAt: u.premiumActivatedAt ?? null,
    createdAt: u.createdAt ?? null,
    updatedAt: u.updatedAt ?? null,
  };
}

function toClientDoc(doc) {
  if (!doc) return doc;
  return { ...doc, id: String(doc._id), _id: String(doc._id) };
}

async function findUserById(id) {
  if (!id) return null;
  const tries = [];
  if (ObjectId.isValid(String(id))) tries.push({ _id: new ObjectId(String(id)) });
  tries.push({ _id: String(id) }, { id: String(id) });
  for (const q of tries) {
    const doc = await users.findOne(q);
    if (doc) return doc;
  }
  return null;
}

async function findById(col, id) {
  if (!id) return null;
  const tries = [];
  if (ObjectId.isValid(String(id))) tries.push({ _id: new ObjectId(String(id)) });
  tries.push({ _id: String(id) });
  for (const q of tries) {
    const doc = await col.findOne(q);
    if (doc) return doc;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Auth: verify the Better Auth JWT (issued by the jwt() plugin on this same
// server, exposed at /api/auth/jwks) and load the trusted user from MongoDB.
// Role/premium ALWAYS come from the database document, never the frontend.
// ---------------------------------------------------------------------------
const jwks = createRemoteJWKSet(new URL(`${AUTH_BASE_URL}/api/auth/jwks`));

async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (!/^Bearer$/i.test(scheme || "") || !token) {
    return fail(res, 401, "Unauthorized. Please log in again.");
  }
  try {
    const { payload } = await jwtVerify(token, jwks);
    const userId = payload.sub || payload.id;
    const doc = await findUserById(userId);
    if (!doc) return fail(res, 401, "Unauthorized. User not found.");
    req.currentUser = serializeUser(doc);
    req.currentUserId = String(doc._id);
    next();
  } catch {
    return fail(res, 401, "Unauthorized. Please log in again.");
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.currentUser) return fail(res, 401, "Unauthorized. Please log in again.");
    if (!roles.includes(req.currentUser.role)) {
      return fail(res, 403, "Forbidden. Your account role cannot do this.");
    }
    next();
  };
}

// ---------------------------------------------------------------------------
// ImgBB upload (server-side only — IMGBB_API_KEY never leaves the server)
// ---------------------------------------------------------------------------
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB
});
const IMAGE_MIME_TYPES = ["image/jpeg", "image/png", "image/webp", "image/gif"];
const MIME_TO_EXT = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/webp": ".webp",
  "image/gif": ".gif",
};

// Fallback storage used only when ImgBB is unavailable (missing/invalid key
// or upstream error). Files are served back by this Express server at
// /uploads/<name>. On Vercel the filesystem is ephemeral, so a valid
// IMGBB_API_KEY is still required for permanent production hosting.
const UPLOAD_DIR =
  process.env.UPLOAD_DIR ||
  (process.env.VERCEL
    ? "/tmp/pizzahub-uploads"
    : path.join(path.dirname(fileURLToPath(import.meta.url)), "uploads"));
try {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
} catch (err) {
  console.error("Could not create upload directory:", err?.message);
}
app.use("/uploads", express.static(UPLOAD_DIR));

function saveImageLocally(file) {
  const ext = MIME_TO_EXT[file.mimetype] || ".png";
  const filename = `${Date.now()}-${crypto.randomBytes(8).toString("hex")}${ext}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, filename), file.buffer);
  const url = `${AUTH_BASE_URL}/uploads/${filename}`;
  return { url, displayUrl: url };
}

async function handleImageUpload(req, res) {
  if (!req.file) return fail(res, 400, "Please choose an image file.");
  if (!IMAGE_MIME_TYPES.includes(req.file.mimetype)) {
    return fail(res, 400, "Only JPG, PNG, WebP or GIF images are allowed.");
  }

  const apiKey = process.env.IMGBB_API_KEY;
  if (apiKey) {
    // Primary path: ImgBB (binary upload).
    try {
      const form = new FormData();
      form.append(
        "image",
        new Blob([req.file.buffer], { type: req.file.mimetype }),
        req.file.originalname || "image"
      );
      form.append("name", req.file.originalname?.replace(/\.[^.]+$/, "") || "image");

      const upstream = await fetch(`https://api.imgbb.com/1/upload?key=${apiKey}`, {
        method: "POST",
        body: form,
      });
      const data = await upstream.json().catch(() => null);
      if (upstream.ok && data?.success && data?.data?.url) {
        return res.json({
          url: data.data.url,
          displayUrl: data.data.display_url || data.data.url,
          hostedBy: "imgbb",
        });
      }
      // ImgBB rejected the upload (e.g. invalid/revoked API key, error 103).
      // Fall through to local storage instead of failing the user's upload.
      console.warn(
        `ImgBB upload failed (${data?.error?.message || upstream.status}); falling back to local storage. ` +
          "Check IMGBB_API_KEY in pizzahub-server/.env."
      );
    } catch (err) {
      console.warn(`ImgBB upload error (${err?.message}); falling back to local storage.`);
    }
  } else {
    console.warn("IMGBB_API_KEY is not set; storing uploaded image locally.");
  }

  try {
    const saved = saveImageLocally(req.file);
    return res.json({ ...saved, hostedBy: "local" });
  } catch (err) {
    console.error("Local image save error:", err?.message);
    return fail(res, 502, "Image upload failed. Please try again.");
  }
}

// Public during signup (the user has no session yet); validated + size-limited.
app.post("/api/upload/profile-image", upload.single("image"), handleImageUpload);
// Vendors only (premium check happens server-side in product creation too).
app.post(
  "/api/upload/product-image",
  requireAuth,
  requireRole("vendor"),
  upload.single("image"),
  handleImageUpload
);

// ---------------------------------------------------------------------------
// Current user
// ---------------------------------------------------------------------------
app.get("/api/me", requireAuth, (req, res) => res.json(req.currentUser));

app.patch("/api/me/profile", requireAuth, async (req, res) => {
  const allowed = {};
  if (typeof req.body?.name === "string" && req.body.name.trim()) allowed.name = req.body.name.trim();
  if (typeof req.body?.image === "string") allowed.image = req.body.image.trim() || null;
  if (req.body && ("role" in req.body || "premium" in req.body)) {
    return fail(res, 400, "Role and Premium cannot be changed here.");
  }
  if (!Object.keys(allowed).length) return fail(res, 400, "Nothing to update.");
  allowed.updatedAt = new Date();
  await users.updateOne({ _id: new ObjectId(req.currentUserId) }, { $set: allowed });
  const fresh = await findUserById(req.currentUserId);
  res.json(serializeUser(fresh));
});

// ---------------------------------------------------------------------------
// Products
// ---------------------------------------------------------------------------
function validateProductBody(body, { partial = false } = {}) {
  const data = {};
  if (!partial || "name" in body) {
    if (typeof body.name !== "string" || !body.name.trim()) return { error: "Product name is required." };
    data.name = body.name.trim();
  }
  if (!partial || "description" in body) {
    if (typeof body.description !== "string" || !body.description.trim()) return { error: "Description is required." };
    data.description = body.description.trim();
  }
  if (!partial || "price" in body) {
    const price = Number(body.price);
    if (!Number.isFinite(price) || price <= 0) return { error: "Price must be a number greater than 0." };
    data.price = Math.round(price * 100) / 100;
  }
  if (!partial || "category" in body) {
    if (!CATEGORIES.includes(body.category)) return { error: "Category must be Pizza or Sides." };
    data.category = body.category;
  }
  if ("image" in body) {
    if (typeof body.image !== "string" || !/^https?:\/\//.test(body.image)) {
      return { error: "Product image must be an image URL (upload one or paste a URL)." };
    }
    data.image = body.image;
  }
  if (!partial && !data.image) return { error: "Product image is required." };
  return { data };
}

app.post("/api/products", requireAuth, requireRole("vendor"), async (req, res) => {
  if (!req.currentUser.premium) {
    return fail(res, 403, "Premium is required to add products. Please activate Vendor Premium first.");
  }
  const { data, error } = validateProductBody(req.body ?? {});
  if (error) return fail(res, 400, error);
  const now = new Date();
  const doc = {
    ...data,
    vendorId: req.currentUserId,
    vendorName: req.currentUser.name,
    vendorEmail: req.currentUser.email,
    vendorImage: req.currentUser.image,
    status: "pending", // never trust a client-sent status
    createdAt: now,
    updatedAt: now,
  };
  const result = await productsCol.insertOne(doc);
  res.status(201).json(toClientDoc({ ...doc, _id: result.insertedId }));
});

app.get("/api/products", async (req, res) => {
  const { page, limit, skip } = parsePaging(req);
  const filter = { status: "approved" };
  if (CATEGORIES.includes(req.query.category)) filter.category = req.query.category;
  if (req.query.search) {
    const rx = new RegExp(escapeRegex(req.query.search), "i");
    filter.$or = [{ name: rx }, { description: rx }];
  }
  const min = Number(req.query.minPrice);
  const max = Number(req.query.maxPrice);
  if (Number.isFinite(min) && min >= 0) filter.price = { ...(filter.price || {}), $gte: min };
  if (Number.isFinite(max) && max >= 0) filter.price = { ...(filter.price || {}), $lte: max };

  const sort =
    req.query.sort === "price-asc"
      ? { price: 1 }
      : req.query.sort === "price-desc"
        ? { price: -1 }
        : { createdAt: -1 };
  const [docs, total] = await Promise.all([
    productsCol.find(filter).sort(sort).skip(skip).limit(limit).toArray(),
    productsCol.countDocuments(filter),
  ]);
  res.json({ products: docs.map(toClientDoc), ...pagingMeta(total, page, limit) });
});

app.get("/api/products/:id", async (req, res) => {
  // Vendors do not view pizza details — they only create pizzas for admin
  // approval. If a vendor JWT is presented, reject here as well (the
  // frontend also guards this with a toast + redirect).
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (/^Bearer$/i.test(scheme || "") && token) {
    try {
      const { payload } = await jwtVerify(token, jwks);
      const doc = await findUserById(payload.sub || payload.id);
      if (doc && serializeUser(doc).role === "vendor") {
        return fail(
          res,
          403,
          "Vendors cannot view pizza details or place orders. Vendors can only create pizzas for admin approval."
        );
      }
    } catch {
      // Invalid/expired token: fall through and treat as a public visitor.
    }
  }
  const doc = await findById(productsCol, req.params.id);
  if (!doc || doc.status !== "approved") return fail(res, 404, "Product not found.");
  res.json(toClientDoc(doc));
});

app.get("/api/vendor/products", requireAuth, requireRole("vendor"), async (req, res) => {
  const docs = await productsCol
    .find({ vendorId: req.currentUserId })
    .sort({ createdAt: -1 })
    .toArray();
  res.json(docs.map(toClientDoc));
});

app.patch("/api/products/:id", requireAuth, requireRole("vendor"), async (req, res) => {
  const doc = await findById(productsCol, req.params.id);
  if (!doc) return fail(res, 404, "Product not found.");
  if (String(doc.vendorId) !== req.currentUserId) return fail(res, 403, "You can only edit your own products.");
  const { data, error } = validateProductBody(req.body ?? {}, { partial: true });
  if (error) return fail(res, 400, error);
  const changed = Object.keys(data).some((k) => String(data[k]) !== String(doc[k] ?? ""));
  const $set = { ...data, updatedAt: new Date() };
  // Editing an approved product sends it back for re-approval.
  if (changed && doc.status === "approved") $set.status = "pending";
  await productsCol.updateOne({ _id: doc._id }, { $set });
  res.json(toClientDoc(await findById(productsCol, req.params.id)));
});

app.delete("/api/products/:id", requireAuth, requireRole("vendor"), async (req, res) => {
  const doc = await findById(productsCol, req.params.id);
  if (!doc) return fail(res, 404, "Product not found.");
  if (String(doc.vendorId) !== req.currentUserId) return fail(res, 403, "You can only delete your own products.");
  await productsCol.deleteOne({ _id: doc._id });
  res.json({ deleted: true });
});

// Admin: all products + approval workflow
app.get("/api/admin/products", requireAuth, requireRole("admin"), async (req, res) => {
  const { page, limit, skip } = parsePaging(req, 20);
  const filter = {};
  if (["pending", "approved", "rejected"].includes(req.query.status)) filter.status = req.query.status;
  if (req.query.search) {
    const rx = new RegExp(escapeRegex(req.query.search), "i");
    filter.$or = [{ name: rx }, { vendorName: rx }, { vendorEmail: rx }];
  }
  const [docs, total] = await Promise.all([
    productsCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    productsCol.countDocuments(filter),
  ]);
  res.json({ products: docs.map(toClientDoc), ...pagingMeta(total, page, limit) });
});

app.patch("/api/admin/products/:id/status", requireAuth, requireRole("admin"), async (req, res) => {
  const status = req.body?.status;
  if (!["approved", "rejected", "pending"].includes(status)) {
    return fail(res, 400, 'Status must be "approved", "rejected" or "pending".');
  }
  const doc = await findById(productsCol, req.params.id);
  if (!doc) return fail(res, 404, "Product not found.");
  await productsCol.updateOne({ _id: doc._id }, { $set: { status, updatedAt: new Date() } });
  res.json(toClientDoc(await findById(productsCol, req.params.id)));
});

// ---------------------------------------------------------------------------
// Orders (no real money for food orders — status is explicit, not "paid")
// ---------------------------------------------------------------------------
app.post("/api/orders", requireAuth, async (req, res) => {
  if (req.currentUser.role === "vendor") {
    return fail(
      res,
      403,
      "Vendors cannot place orders. Vendors can only create pizzas for admin approval."
    );
  }
  const productId = req.body?.productId;
  const quantity = parseInt(req.body?.quantity ?? "1", 10);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
    return fail(res, 400, "Quantity must be between 1 and 99.");
  }
  const product = await findById(productsCol, productId);
  if (!product || product.status !== "approved") return fail(res, 404, "This product is not available to order.");
  const now = new Date();
  const doc = {
    customerId: req.currentUserId,
    customerName: req.currentUser.name,
    customerEmail: req.currentUser.email,
    vendorId: String(product.vendorId),
    vendorName: product.vendorName ?? "",
    productId: String(product._id),
    productName: product.name,
    productImage: product.image ?? null,
    price: product.price, // snapshot from MongoDB — never the client's price
    quantity,
    totalAmount: Math.round(product.price * quantity * 100) / 100,
    status: "pending",
    paymentNote: "Demo order — no online payment taken",
    createdAt: now,
    updatedAt: now,
  };
  const result = await ordersCol.insertOne(doc);
  res.status(201).json(toClientDoc({ ...doc, _id: result.insertedId }));
});

app.get("/api/orders/my", requireAuth, async (req, res) => {
  const docs = await ordersCol.find({ customerId: req.currentUserId }).sort({ createdAt: -1 }).toArray();
  res.json(docs.map(toClientDoc));
});

app.patch("/api/orders/:id/cancel", requireAuth, async (req, res) => {
  const order = await findById(ordersCol, req.params.id);
  if (!order) return fail(res, 404, "Order not found.");
  if (String(order.customerId) !== req.currentUserId) return fail(res, 403, "You can only cancel your own orders.");
  if (!["pending", "accepted"].includes(order.status)) {
    return fail(res, 400, `A ${order.status} order cannot be cancelled.`);
  }
  await ordersCol.updateOne({ _id: order._id }, { $set: { status: "cancelled", updatedAt: new Date() } });
  res.json(toClientDoc(await findById(ordersCol, req.params.id)));
});

app.get("/api/vendor/orders", requireAuth, requireRole("vendor"), async (req, res) => {
  const filter = { vendorId: req.currentUserId };
  if (["pending", "accepted", "cancelled", "completed"].includes(req.query.status)) {
    filter.status = req.query.status;
  }
  const docs = await ordersCol.find(filter).sort({ createdAt: -1 }).toArray();
  res.json(docs.map(toClientDoc));
});

const ORDER_TRANSITIONS = {
  accepted: ["pending"],
  cancelled: ["pending", "accepted"],
  completed: ["accepted"],
};

app.patch("/api/vendor/orders/:id/status", requireAuth, requireRole("vendor"), async (req, res) => {
  const status = req.body?.status;
  if (!Object.keys(ORDER_TRANSITIONS).includes(status)) {
    return fail(res, 400, 'Status must be "accepted", "cancelled" or "completed".');
  }
  const order = await findById(ordersCol, req.params.id);
  if (!order) return fail(res, 404, "Order not found.");
  if (String(order.vendorId) !== req.currentUserId) return fail(res, 403, "You can only manage orders for your own products.");
  if (!ORDER_TRANSITIONS[status].includes(order.status)) {
    return fail(res, 400, `Cannot move a ${order.status} order to ${status}.`);
  }
  await ordersCol.updateOne({ _id: order._id }, { $set: { status, updatedAt: new Date() } });
  res.json(toClientDoc(await findById(ordersCol, req.params.id)));
});

app.get("/api/admin/orders", requireAuth, requireRole("admin"), async (req, res) => {
  const { page, limit, skip } = parsePaging(req, 20);
  const filter = {};
  if (["pending", "accepted", "cancelled", "completed"].includes(req.query.status)) filter.status = req.query.status;
  if (req.query.search) {
    const rx = new RegExp(escapeRegex(req.query.search), "i");
    filter.$or = [{ productName: rx }, { customerName: rx }, { customerEmail: rx }, { vendorName: rx }];
  }
  const [docs, total] = await Promise.all([
    ordersCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    ordersCol.countDocuments(filter),
  ]);
  res.json({ orders: docs.map(toClientDoc), ...pagingMeta(total, page, limit) });
});

// ---------------------------------------------------------------------------
// Stripe — Vendor Premium (one-time payment, NO webhooks anywhere).
// Flow: create-checkout-session -> Stripe Checkout -> /payment-success ->
// POST verify-payment, which re-retrieves the session from Stripe and only
// then flips premium:true in MongoDB. Idempotent via a unique index on
// stripeCheckoutSessionId.
// ---------------------------------------------------------------------------
const STRIPE_PRICE_ID = process.env.STRIPE_PRICE_ID || "price_1Umbgp1nXYnSJ9tq31r9VS3A";

function getStripe() {
  if (!process.env.STRIPE_SECRET_KEY) return null;
  return new Stripe(process.env.STRIPE_SECRET_KEY);
}

app.post("/api/stripe/create-checkout-session", requireAuth, requireRole("vendor"), async (req, res) => {
  if (req.currentUser.premium) return fail(res, 409, "Vendor Premium is already active for this account.");
  const stripe = getStripe();
  if (!stripe) return fail(res, 503, "Stripe is not configured on the server.");

  try {
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      customer_email: req.currentUser.email, // pre-filled from the trusted session/DB user
      client_reference_id: req.currentUserId,
      line_items: [{ price: STRIPE_PRICE_ID, quantity: 1 }],
      metadata: {
        userId: req.currentUserId,
        email: req.currentUser.email,
        priceId: STRIPE_PRICE_ID,
        purpose: "vendor_premium",
      },
      payment_intent_data: {
        metadata: { userId: req.currentUserId, purpose: "vendor_premium" },
      },
      success_url: `${CLIENT_URL}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${CLIENT_URL}/payment-cancel`,
    });
    res.json({ url: session.url, sessionId: session.id });
  } catch (err) {
    console.error("Stripe checkout error:", err?.message);
    fail(res, 502, "Could not start Stripe Checkout. Please try again.");
  }
});

app.post("/api/stripe/verify-payment", requireAuth, async (req, res) => {
  const sessionId = req.body?.sessionId;
  if (!sessionId || typeof sessionId !== "string") return fail(res, 400, "Missing Stripe session_id.");
  const stripe = getStripe();
  if (!stripe) return fail(res, 503, "Stripe is not configured on the server.");

  // Already-activated session: safe, idempotent repeat call.
  const existing = await paymentsCol.findOne({ stripeCheckoutSessionId: sessionId });
  if (existing) {
    if (String(existing.userId) !== req.currentUserId) return fail(res, 403, "This payment belongs to another account.");
    return res.json({ premium: true, alreadyVerified: true, payment: toClientDoc(existing) });
  }
  if (req.currentUser.role !== "vendor") return fail(res, 403, "Only vendors can activate Vendor Premium.");

  let session;
  let lineItems;
  try {
    session = await stripe.checkout.sessions.retrieve(sessionId);
    lineItems = await stripe.checkout.sessions.listLineItems(sessionId, { limit: 100 });
  } catch {
    return fail(res, 400, "Payment session could not be verified with Stripe.");
  }

  const checks = [
    session.metadata?.userId === req.currentUserId,
    session.client_reference_id === req.currentUserId,
    session.metadata?.purpose === "vendor_premium",
    session.mode === "payment",
    session.payment_status === "paid",
    Array.isArray(lineItems.data) && lineItems.data.length === 1,
    lineItems.data?.[0]?.price?.id === STRIPE_PRICE_ID,
    lineItems.data?.[0]?.quantity === 1,
  ];
  if (checks.some((c) => !c)) {
    return fail(res, 400, "Payment could not be verified. Premium was not activated.");
  }

  const item = lineItems.data[0];
  const now = new Date();
  const paymentDoc = {
    userId: req.currentUserId,
    userEmail: req.currentUser.email,
    stripeCheckoutSessionId: session.id,
    stripePaymentIntentId: typeof session.payment_intent === "string" ? session.payment_intent : session.payment_intent?.id ?? null,
    priceId: item.price.id,
    amount: (session.amount_total ?? 0) / 100,
    currency: (session.currency || item.price.currency || "usd").toLowerCase(),
    status: "paid",
    purpose: "vendor_premium",
    createdAt: new Date(session.created * 1000),
    verifiedAt: now,
  };

  try {
    await paymentsCol.insertOne(paymentDoc);
  } catch (err) {
    if (err?.code === 11000) {
      // Lost a race with a duplicate verify call — treat as already verified.
      const dup = await paymentsCol.findOne({ stripeCheckoutSessionId: sessionId });
      return res.json({ premium: true, alreadyVerified: true, payment: toClientDoc(dup) });
    }
    throw err;
  }

  await users.updateOne(
    { _id: new ObjectId(req.currentUserId) },
    {
      $set: {
        premium: true,
        premiumActivatedAt: now,
        stripeCheckoutSessionId: session.id,
        stripePaymentIntentId: paymentDoc.stripePaymentIntentId,
        updatedAt: now,
      },
    }
  );

  const fresh = await findUserById(req.currentUserId);
  res.json({ premium: true, alreadyVerified: false, user: serializeUser(fresh), payment: toClientDoc(paymentDoc) });
});

app.get("/api/stripe/payment-status", requireAuth, async (req, res) => {
  const mine = await paymentsCol.find({ userId: req.currentUserId }).sort({ createdAt: -1 }).toArray();
  res.json({ premium: req.currentUser.premium, payments: mine.map(toClientDoc) });
});

app.get("/api/admin/payments", requireAuth, requireRole("admin"), async (req, res) => {
  const { page, limit, skip } = parsePaging(req, 20);
  const filter = {};
  if (req.query.search) {
    const rx = new RegExp(escapeRegex(req.query.search), "i");
    filter.userEmail = rx;
  }
  const [docs, total] = await Promise.all([
    paymentsCol.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    paymentsCol.countDocuments(filter),
  ]);
  const enriched = await Promise.all(
    docs.map(async (p) => {
      const u = await findUserById(p.userId);
      return { ...toClientDoc(p), vendorName: u?.name ?? "", premiumActive: u?.premium === true };
    })
  );
  res.json({ payments: enriched, ...pagingMeta(total, page, limit) });
});

// ---------------------------------------------------------------------------
// Dashboards / admin users & stats
// ---------------------------------------------------------------------------
async function orderStats(filter) {
  const [pending, accepted, cancelled, completed, total] = await Promise.all([
    ordersCol.countDocuments({ ...filter, status: "pending" }),
    ordersCol.countDocuments({ ...filter, status: "accepted" }),
    ordersCol.countDocuments({ ...filter, status: "cancelled" }),
    ordersCol.countDocuments({ ...filter, status: "completed" }),
    ordersCol.countDocuments(filter),
  ]);
  return { total, pending, accepted, cancelled, completed };
}

app.get("/api/dashboard/user", requireAuth, async (req, res) => {
  const stats = await orderStats({ customerId: req.currentUserId });
  const recentOrders = (
    await ordersCol.find({ customerId: req.currentUserId }).sort({ createdAt: -1 }).limit(5).toArray()
  ).map(toClientDoc);
  res.json({ stats, recentOrders });
});

app.get("/api/dashboard/vendor", requireAuth, requireRole("vendor"), async (req, res) => {
  const [totalProducts, approved, pending, rejected] = await Promise.all([
    productsCol.countDocuments({ vendorId: req.currentUserId }),
    productsCol.countDocuments({ vendorId: req.currentUserId, status: "approved" }),
    productsCol.countDocuments({ vendorId: req.currentUserId, status: "pending" }),
    productsCol.countDocuments({ vendorId: req.currentUserId, status: "rejected" }),
  ]);
  const orders = await orderStats({ vendorId: req.currentUserId });
  res.json({
    premium: req.currentUser.premium,
    products: { total: totalProducts, approved, pending, rejected },
    orders,
  });
});

function adminUserFilter(req, forcedRole) {
  const filter = {};
  if (forcedRole) filter.role = forcedRole;
  else if (ROLES.includes(req.query.role)) filter.role = req.query.role;
  if (req.query.premium === "true") filter.premium = true;
  if (req.query.premium === "false") filter.premium = { $ne: true };
  if (req.query.search) {
    const rx = new RegExp(escapeRegex(req.query.search), "i");
    filter.$or = [{ name: rx }, { email: rx }];
  }
  return filter;
}

async function listUsers(req, res, forcedRole) {
  const { page, limit, skip } = parsePaging(req, 20);
  const filter = adminUserFilter(req, forcedRole);
  const [docs, total] = await Promise.all([
    users.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    users.countDocuments(filter),
  ]);
  const withProductCounts = await Promise.all(
    docs.map(async (u) => {
      const vendorId = String(u._id);
      return {
        ...serializeUser(u),
        productCount: await productsCol.countDocuments({ vendorId }),
        orderCount: await ordersCol.countDocuments({ customerId: vendorId }),
        incomingOrderCount: await ordersCol.countDocuments({ vendorId }),
      };
    })
  );
  res.json({ users: withProductCounts, ...pagingMeta(total, page, limit) });
}

app.get("/api/admin/users", requireAuth, requireRole("admin"), (req, res) => listUsers(req, res, null));
app.get("/api/admin/vendors", requireAuth, requireRole("admin"), (req, res) => listUsers(req, res, "vendor"));
app.get("/api/admin/customers", requireAuth, requireRole("admin"), (req, res) => listUsers(req, res, "user"));

app.get("/api/admin/stats", requireAuth, requireRole("admin"), async (req, res) => {
  const [registeredUsers, vendors, customers, premiumVendors, totalProducts, pendingApprovals, orders] =
    await Promise.all([
      users.countDocuments({}),
      users.countDocuments({ role: "vendor" }),
      users.countDocuments({ role: { $nin: ["vendor", "admin"] } }),
      users.countDocuments({ role: "vendor", premium: true }),
      productsCol.countDocuments({}),
      productsCol.countDocuments({ status: "pending" }),
      orderStats({}),
    ]);
  res.json({
    totalUsers: registeredUsers,
    totalVendors: vendors,
    totalCustomers: customers,
    totalPremiumVendors: premiumVendors,
    totalProducts,
    pendingApprovals,
    orders,
  });
});

// ---------------------------------------------------------------------------
// Legacy AidCircle event endpoints (kept for backward compatibility — the
// marketplace UI no longer links to them).
// ---------------------------------------------------------------------------
app.post("/create-event", requireAuth, async (req, res) => {
  const result = await eventsCol.insertOne(req.body);
  res.send(result);
});

app.get("/events", async (req, res) => {
  const result = await eventsCol.find().toArray();
  res.send(result);
});

app.get("/events/:id", requireAuth, async (req, res) => {
  const result = await findById(eventsCol, req.params.id);
  res.send(result);
});

app.post("/joined", async (req, res) => {
  const result = await joinedCol.insertOne(req.body);
  res.send(result);
});

app.get("/manage-event/:email", async (req, res) => {
  const result = await joinedCol.find({ email: req.params.email }).toArray();
  res.send(result);
});

app.patch("/manage-event/:id", async (req, res) => {
  const { id } = req.params;
  const result = await joinedCol.updateOne({ _id: id }, { $set: req.body });
  await eventsCol.updateOne({ _id: new ObjectId(id) }, { $set: req.body });
  res.json(result);
});

app.delete("/manage-event/:id", async (req, res) => {
  const result = await joinedCol.deleteOne({ _id: req.params.id });
  res.send(result);
});

app.get("/", (req, res) => {
  res.send("PizzaHub API");
});

// JSON error fallback (e.g. multer limit / malformed JSON)
app.use((err, req, res, next) => {
  if (err?.code === "LIMIT_FILE_SIZE") return fail(res, 400, "Image is too large (max 5 MB).");
  if (err instanceof SyntaxError) return fail(res, 400, "Invalid JSON body.");
  console.error("Server error:", err?.message);
  return fail(res, 500, "Something went wrong on the server.");
});

app.listen(port, () => {
  console.log(`PizzaHub API listening on port ${port}`);
});

export default app;
