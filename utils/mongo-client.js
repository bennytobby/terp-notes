const { MongoClient, ServerApiVersion } = require('mongodb');

// One client for the whole process. The driver keeps a connection pool, so concurrent requests
// share connections instead of opening their own. The pool is kept small because every warm
// serverless instance holds its own.
//
// No timeoutMS here: before driver 7.8.0 a write that ran out of timeoutMS could leave its reply
// on the connection for the next user's query (GHSA-77w5-j825-v4qm). Use maxTimeMS on a single
// query when one needs a time limit.
//
// No OIDC sign-in either. Drivers before 7.9.0 could send an OIDC callback's token to a host
// outside ALLOWED_HOSTS when ENVIRONMENT was also set (GHSA-c5cf-gf4q-92vj); the connection string
// comes only from MONGO_CONNECTION_STRING. If OIDC is ever added, don't set ENVIRONMENT together
// with OIDC_CALLBACK or OIDC_HUMAN_CALLBACK (7.9.0 refuses that combination).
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
