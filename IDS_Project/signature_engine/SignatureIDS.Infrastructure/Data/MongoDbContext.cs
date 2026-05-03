using Microsoft.Extensions.Configuration;
using MongoDB.Bson.Serialization;
using MongoDB.Driver;
using SignatureIDS.Core.Domain.Entity;
using System;
using System.Collections.Generic;
using System.Text;

namespace SignatureIDS.Infrastructure.Data
{
    /// <summary>
    /// Provides typed access to MongoDB collections used by the IDS.
    /// The connection string and database name are read from configuration at startup.
    /// </summary>
    public class MongoDbContext
    {
        private readonly IMongoDatabase _database;

        static MongoDbContext()
        {
            BsonClassMap.RegisterClassMap<Rule>(cm =>
            {
                cm.AutoMap();
                cm.SetIgnoreExtraElements(true);
            });
        }

        public MongoDbContext(IConfiguration configuration)
        {
            var connectionString = configuration["MONGODB_CONNECTION_STRING"] ?? throw new InvalidOperationException("MONGODB_CONNECTION_STRING is not configured");
            var databaseName = configuration["MONGODB_DATABASE_NAME"] ?? throw new InvalidOperationException("MONGODB_DATABASE_NAME is not configured");

            var client = new MongoClient(connectionString);
            _database = client.GetDatabase(databaseName);
        }

        public IMongoCollection<Rule> Rules => _database.GetCollection<Rule>("Rules");
        public IMongoCollection<SyncMetadata> SyncMetadata => _database.GetCollection<SyncMetadata>("SyncMetadata");
    }
}
