using SignatureIDS.Core.Configuration;
using SignatureIDS.Core.ServiceContracts;
using SignatureIDS.Core.ServiceContracts.Repositories;
using SignatureIDS.Infrastructure.Data;
using SignatureIDS.Infrastructure.Repositories;
using SignatureIDS.Infrastructure.Services;

namespace SignatureIDS.Worker.StartupExtensions
{
    /// <summary>
    /// Extension methods for registering all SignatureIDS services into the DI container.
    /// </summary>
    public static class ConfigureServicesExtension
    {
        /// <summary>
        /// Registers MongoDB, repositories, HTTP clients, and all detection services.
        /// </summary>
        public static void ConfigureServices(this IServiceCollection services, IConfiguration configuration)
        {
            // ========================================
            // SETTINGS
            // ========================================
            services.Configure<DetectionSettings>(configuration.GetSection("Detection"));

            // ========================================
            // CACHE
            // ========================================
            services.AddMemoryCache();

            // ========================================
            // MONGODB
            // ========================================
            services.AddSingleton<MongoDbContext>();

            // ========================================
            // REPOSITORIES
            // ========================================
            services.AddSingleton<IRulesRepository, RulesRepository>();

            // ========================================
            // HTTP CLIENTS
            // ========================================
            services.AddHttpClient<IRulesSyncService, RulesSyncService>(client =>
            {
                client.Timeout = TimeSpan.FromMinutes(15);
            })
            .AddStandardResilienceHandler();
            services.AddHttpClient<IAlertDispatcherService, AlertDispatcherService>();
            services.AddHttpClient<IMlForwarderService, MlForwarderService>();

            // ========================================
            // SERVICES
            // ========================================
            services.AddSingleton<IPacketCaptureService, PacketCaptureService>();
            services.AddSingleton<ISignatureDetectionService, SignatureDetectionService>();
            services.AddSingleton<IFlowFeatureExtractor, FlowFeatureExtractor>();
            services.AddSingleton<ICsvSerializer, CsvSerializer>();

            // ========================================
            // WORKER
            // ========================================
            services.AddHostedService<Worker>();
        }
    }
}
