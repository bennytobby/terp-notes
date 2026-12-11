const { MongoClient, ServerApiVersion } = require('mongodb');

// One client for the whole process. The driver keeps a connection pool, so concurrent requests
// share connections instead of opening their own. The pool is kept small because every warm
// serverless instance holds its own.
//
// No timeoutMS here: before driver 7.8.0 a write that ran out of timeoutMS could leave its reply
// on the connection for the next user's query (GHSA-77w5-j825-v4qm). Use maxTimeMS on a single
// query when one needs a time limit.
function mongoClientOptions(env = process.env) {
    return {
        serverApi: ServerApiVersion.v1,
        maxPoolSize: Number(env.MONGO_MAX_POOL) || 10,
        minPoolSize: 0,
        maxIdleTimeMS: 60_000,
        serverSelectionTimeoutMS: 8_000,
        retryWrites: true
    };
}

// Creating the client doesn't connect; the first request does.
function createMongoClient(uri, env = process.env) {
    return new MongoClient(uri, mongoClientOptions(env));
}

module.exports = { createMongoClient, mongoClientOptions };
