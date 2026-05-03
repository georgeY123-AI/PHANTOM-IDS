using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using SignatureIDS.Core.DTO.Detection;
using SignatureIDS.Core.ServiceContracts;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace SignatureIDS.Infrastructure.Services;

/// <summary>
/// Sends alerts to the PHANTOM Flask dashboard at /alert.
/// Uses StringContent with explicit Content-Length to avoid chunked encoding
/// issues with eventlet/Flask. Also sends DoS subtypes to /detection_alert.
/// </summary>
public class AlertDispatcherService : IAlertDispatcherService
{
    private readonly HttpClient _http;
    private readonly string _endpoint;
    private readonly ILogger<AlertDispatcherService> _logger;

    public AlertDispatcherService(
        HttpClient http,
        IConfiguration configuration,
        ILogger<AlertDispatcherService> logger)
    {
        _http = http;
        _endpoint = configuration["DashboardApi:BaseUrl"]
            ?? throw new InvalidOperationException("DashboardApi:BaseUrl is not configured");
        _logger = logger;
    }

    public async Task SendAsync(Alert alert)
    {
        try
        {
            // Build JSON payload with camelCase field names matching Flask app.py
            var payload = new
            {
                timestamp = alert.Timestamp.ToString("MM/dd/yyyy hh:mm:ss tt"),
                sid = alert.Sid,
                msg = alert.Msg,
                srcIp = alert.SrcIp,
                dstIp = alert.DstIp,
                srcPort = alert.SrcPort,
                dstPort = alert.DstPort,
                protocol = alert.Protocol,
                detectionSource = alert.DetectionSource,
                classDescription = alert.ClassDescription,
                priority = alert.Priority,
                attackSubtype = alert.AttackSubtype,
            };

            // Use StringContent with explicit Content-Length (NOT PostAsJsonAsync)
            // to avoid chunked transfer encoding which breaks Flask/threading
            var jsonString = JsonSerializer.Serialize(payload);
            using var content = new StringContent(jsonString, Encoding.UTF8, "application/json");

            // Send to /alert (Flask dashboard endpoint)
            var response = await _http.PostAsync($"{_endpoint}/alert", content);

            if (response.IsSuccessStatusCode)
            {
                _logger.LogDebug("[DISPATCH] Sent: {Source} {Msg}", alert.DetectionSource, alert.Msg);
            }
            else
            {
                _logger.LogWarning("[DISPATCH] Failed: {Status} for {Msg}",
                    response.StatusCode, alert.Msg);
            }

            // If DoS with subtype → also send to /detection_alert
            if (alert.DetectionSource == "ML" &&
                string.Equals(alert.Msg, "DOS", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(alert.AttackSubtype))
            {
                var detPayload = new
                {
                    alert_type = "DOS_DETECT",
                    subtype = alert.AttackSubtype,
                    src_ip = alert.SrcIp,
                    dst_ip = alert.DstIp,
                    dst_port = alert.DstPort,
                    severity = alert.Priority switch
                    {
                        1 => "CRITICAL",
                        2 => "HIGH",
                        _ => "MEDIUM"
                    },
                    details = $"DoS {alert.AttackSubtype} | {alert.SrcIp}→{alert.DstIp}:{alert.DstPort} | {alert.Protocol}",
                };

                var detJson = JsonSerializer.Serialize(detPayload);
                using var detContent = new StringContent(detJson, Encoding.UTF8, "application/json");
                await _http.PostAsync($"{_endpoint}/detection_alert", detContent);
            }
        }
        catch (Exception ex)
        {
            // Never throw — pipeline must not be interrupted by dispatch failures
            _logger.LogError(ex, "[DISPATCH] Exception for {Msg}. Pipeline continues.", alert.Msg);
        }
    }
}


