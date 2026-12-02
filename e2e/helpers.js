// Shared test helpers. Tests that use these need a local MongoDB (CI provides one).
const { S3Client } = require("@aws-sdk/client-s3");
const bcrypt = require("bcrypt");
const { MongoClient } = require("mongodb");

const mongoUrl = process.env.MONGO_CONNECTION_STRING;
const localMongoUrl = "mongodb://127.0.0.1:27017";
const DB = "terpnotes_e2e";

async function withDb(fn) {
    if (process.env.BASE_URL) {
        throw new Error("Database fixtures are only available for local E2E tests");
    }
    const client = new MongoClient(mongoUrl || localMongoUrl);
    await client.connect();
    try {
        return await fn(client.db(DB));
    } finally {
        await client.close();
    }
}

/** Creates (or recreates) a verified user and returns their password. */
async function seedUser(user, password = "correct horse battery staple") {
    await withDb(async (db) => {
        const users = db.collection("users");
        await users.deleteMany({ userid: user.userid });
        await users.insertOne({
            role: "contributor",
            isVerified: true,
            createdAt: new Date(),
            ...user,
            pass: await bcrypt.hash(password, 10),
        });
    });
    return password;
}

async function signIn(page, userid, password) {
    await page.goto("/login");
    await page.getByLabel("Username").fill(userid);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Log in", exact: true }).click();
    await page.waitForURL(/\/dashboard$/);
}

const needsDb = !mongoUrl || Boolean(process.env.BASE_URL);

function createTestS3Client() {
    return new S3Client({
        endpoint: process.env.AWS_S3_ENDPOINT,
        forcePathStyle: true,
        region: "us-east-1",
        credentials: {
            accessKeyId: process.env.AWS_ACCESS_KEY_ID,
            secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
        },
    });
}

module.exports = { createTestS3Client, withDb, seedUser, signIn, needsDb, DB, localMongoUrl };
