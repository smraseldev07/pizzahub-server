import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { jwt } from "better-auth/plugins";
import { getMongoClient, getDb, DB_NAME } from "./db.js";

// Better Auth runs on the Express server (mounted at /api/auth in index.js).
// The same MongoClient/db used here is reused by every other API route.
const client = await getMongoClient();
const db = await getDb();

const ALLOWED_ROLES = ["user", "vendor"];

export const auth = betterAuth({
  appName: "PizzaHub",
  baseURL: process.env.BETTER_AUTH_URL || "http://localhost:8000",
  database: mongodbAdapter(db, { client }),
  trustedOrigins: [
    process.env.CLIENT_URL || "http://localhost:3000",
    "http://localhost:3000",
  ],
  emailAndPassword: {
    enabled: true,
  },
  // Google is enabled only when both credentials are configured on the
  // server (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in pizzahub-server/.env).
  socialProviders: process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
    ? {
        google: {
          clientId: process.env.GOOGLE_CLIENT_ID,
          clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        },
      }
    : undefined,
  user: {
    additionalFields: {
      // Signup may choose "user" (customer) or "vendor" — the create hook
      // below forces anything else (including "admin") back to "user".
      // Admins are promoted manually in MongoDB only.
      role: {
        type: "string",
        required: false,
        defaultValue: "user",
      },
      // Never accepted from the client. Only the Stripe verify-payment
      // endpoint (server-side, after retrieving the paid Checkout Session
      // from Stripe) may set this to true.
      premium: {
        type: "boolean",
        required: false,
        defaultValue: false,
        input: false,
      },
    },
  },
  databaseHooks: {
    user: {
      create: {
        before: async (user) => ({
          data: {
            ...user,
            role: ALLOWED_ROLES.includes(user.role) ? user.role : "user",
            premium: false,
          },
        }),
      },
      update: {
        before: async (user) => {
          // Clients must never change role/premium via profile updates.
          const { role, premium, ...rest } = user ?? {};
          return { data: rest };
        },
      },
    },
  },
  plugins: [jwt()],
  // NOTE: no session cookieCache — role/premium must always be read fresh
  // from MongoDB (backend /api/me and role guards load the user document),
  // so a Premium purchase or an admin promotion takes effect immediately.
});

export const authDb = db;
export { DB_NAME };
