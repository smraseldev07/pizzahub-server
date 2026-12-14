import { MongoClient } from "mongodb";

// One reusable MongoClient for the whole process (Better Auth + APIs share it).
// The connection promise is cached so concurrent first requests attach to the
// same connection attempt instead of opening duplicate clients. The client is
// never closed per-request — this is what prevents MongoTopologyClosedError.
const DB_NAME = process.env.MONGODB_DB || "aid-circle";

let client = null;
let clientPromise = null;

export function getMongoClient() {
  if (client) return Promise.resolve(client);
  if (!clientPromise) {
    const fresh = new MongoClient(process.env.MONGODB_URI, {
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 10000,
    });
    clientPromise = fresh
      .connect()
      .then((connected) => {
        client = connected;
        console.log("Connected to MongoDB");
        return connected;
      })
      .catch((err) => {
        // Allow a later call to retry instead of caching a rejected promise.
        clientPromise = null;
        throw err;
      });
  }
  return clientPromise;
}

export async function getDb() {
  const connected = await getMongoClient();
  return connected.db(DB_NAME);
}

export { DB_NAME };
