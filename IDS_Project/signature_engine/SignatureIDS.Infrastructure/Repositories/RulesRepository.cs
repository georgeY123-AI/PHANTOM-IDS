using MongoDB.Driver;
using SignatureIDS.Core.Domain.Entity;
using SignatureIDS.Core.ServiceContracts.Repositories;
using SignatureIDS.Infrastructure.Data;
using System;
using System.Collections.Generic;
using System.Text;

namespace SignatureIDS.Infrastructure.Repositories
{
    /// <inheritdoc cref="IRulesRepository"/>
    public class RulesRepository : IRulesRepository
    {
        private readonly IMongoCollection<Rule> _rules;

        public RulesRepository(MongoDbContext context)
        {
            _rules = context.Rules;
        }

        public async Task DisableAsync(int sid)
        {
            var update = Builders<Rule>.Update.Set(r => r.Enable, false);
            await _rules.UpdateOneAsync(r => r.Sid == sid, update);
        }

        public async Task<List<Rule>> GetAllEnabledAsync()
        {
            return await _rules
                .Find(r => r.Enable == true)
                .ToListAsync();
        }

        public async Task<Rule?> GetBySidAsync(int sid)
        {
            return await _rules
                .Find(r => r.Sid == sid)
                .FirstOrDefaultAsync();
        }

        public async Task UpsertAsync(Rule rule)
        {
            await _rules.ReplaceOneAsync(
                r => r.Sid == rule.Sid,
                rule,
                new ReplaceOptions { IsUpsert = true });
        }

        public async Task BulkUpsertAsync(IEnumerable<Rule> rules)
        {
            var requests = rules.Select(rule =>
                new ReplaceOneModel<Rule>(
                    Builders<Rule>.Filter.Eq(r => r.Sid, rule.Sid),
                    rule)
                { IsUpsert = true });

            await _rules.BulkWriteAsync(requests);
        }
    }
}
