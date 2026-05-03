using Microsoft.Extensions.Options;
using SignatureIDS.Core.Configuration;
using SignatureIDS.Core.DTO.Detection;
using SignatureIDS.Core.ServiceContracts;
using System.Collections.Concurrent;
using System.Threading.Channels;

namespace SignatureIDS.Worker;

public class Worker : BackgroundService
{
    private readonly Channel<PacketHeaders> _channel = Channel.CreateUnbounded<PacketHeaders>();
    private readonly List<PacketHeaders> _mlBuffer = [];
    private DateTime _windowStart = DateTime.UtcNow;
    private readonly Lock _bufferLock = new();

    private const int MlWindowSeconds = 5;
    private const int MaxBufferSize = 5000;
    private const int EmptyWindowsBeforeClear = 3;  // was 1 — increased to prevent premature clear

    // ── Per-SID rate limiting ────────────────────────────────────
    // After firing once for a given SID+srcIP, suppress duplicates
    // for this many seconds. Prevents alert flood from retransmissions
    // and lingering packets after attack tools stop.
    private const int SidCooldownSeconds = 30;
    private readonly ConcurrentDictionary<string, DateTime> _sidLastFired = new();

    private int _consecutiveNormalWindows = 0;
    private bool _attackActive = false;

    private readonly ILogger<Worker> _logger;
    private readonly IConfiguration _config;
    private readonly IPacketCaptureService _capture;
    private readonly ISignatureDetectionService _detection;
    private readonly IFlowFeatureExtractor _featureExtractor;
    private readonly ICsvSerializer _csvSerializer;
    private readonly IMlForwarderService _mlForwarder;
    private readonly IAlertDispatcherService _alertDispatcher;
    private readonly IRulesSyncService _rulesSync;
    private readonly DetectionSettings _detectionSettings;

    public Worker(
        ILogger<Worker> logger,
        IConfiguration config,
        IPacketCaptureService capture,
        ISignatureDetectionService detection,
        IFlowFeatureExtractor featureExtractor,
        ICsvSerializer csvSerializer,
        IMlForwarderService mlForwarder,
        IAlertDispatcherService alertDispatcher,
        IRulesSyncService rulesSync,
        IOptions<DetectionSettings> detectionSettings)
    {
        _logger = logger;
        _config = config;
        _capture = capture;
        _detection = detection;
        _featureExtractor = featureExtractor;
        _csvSerializer = csvSerializer;
        _mlForwarder = mlForwarder;
        _alertDispatcher = alertDispatcher;
        _rulesSync = rulesSync;
        _detectionSettings = detectionSettings.Value;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_config["Capture:Interface"] is null)
        {
            _logger.LogWarning("No capture interface configured.");
            foreach (var device in SharpPcap.CaptureDeviceList.Instance)
                _logger.LogInformation("  {Name} | {Description}", device.Name, device.Description);
            return;
        }

        var iface = _config["Capture:Interface"]!;
        _logger.LogInformation("PHANTOM IDS v3 starting on: {Interface}", iface);

        try
        {
            _logger.LogInformation("Syncing Snort rules...");
            await _rulesSync.SyncNowAsync(stoppingToken);
            _logger.LogInformation("Rules sync complete.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Rules sync failed. Using existing rules.");
        }

        _capture.StartCapture(iface, packet => _channel.Writer.TryWrite(packet));
        _logger.LogInformation("Capturing on {Interface}. ML window: {Win}s, buffer cap: {Cap}, SID cooldown: {Cool}s",
            iface, MlWindowSeconds, MaxBufferSize, SidCooldownSeconds);

        _ = Task.Run(() => MlWindowTimerLoop(stoppingToken), stoppingToken);
        _ = Task.Run(() => SidCooldownCleanupLoop(stoppingToken), stoppingToken);

        await foreach (var packet in _channel.Reader.ReadAllAsync(stoppingToken))
        {
            // ── Task A: Signature detection (per-packet) ─────────────
            DetectionResult? result;
            try
            {
                result = await _detection.DetectAsync(packet);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Signature detection error. Buffering.");
                AddToBuffer(packet);
                continue;
            }

            if (result is { IsMatch: true, MatchedRule: not null })
            {
                var rule = result.MatchedRule;
                var threshold = _detectionSettings.AlertSeverityThreshold;

                if (threshold == 0 || rule.Priority <= threshold)
                {
                    // ── Per-SID rate limiting ─────────────────────────
                    var cooldownKey = $"{rule.Sid}|{packet.SrcIp}";
                    if (_sidLastFired.TryGetValue(cooldownKey, out var lastFired)
                        && (DateTime.UtcNow - lastFired).TotalSeconds < SidCooldownSeconds)
                    {
                        // Suppressed — still buffer the packet for ML
                        AddToBuffer(packet);
                        continue;
                    }
                    _sidLastFired[cooldownKey] = DateTime.UtcNow;

                    var alert = new Alert
                    {
                        Timestamp = packet.Timestamp,
                        Sid = rule.Sid,
                        Msg = rule.Msg,
                        SrcIp = packet.SrcIp,
                        DstIp = packet.DstIp,
                        SrcPort = packet.SrcPort,
                        DstPort = packet.DstPort,
                        Protocol = packet.Protocol,
                        DetectionSource = "Signature",
                        ClassDescription = rule.ClassDescription,
                        Priority = rule.Priority,
                    };

                    _logger.LogWarning("[SIG] {Msg} | {Src}→{Dst}:{Port} | SID={Sid} P{Pri}",
                        rule.Msg, packet.SrcIp, packet.DstIp, packet.DstPort, rule.Sid, rule.Priority);

                    await _alertDispatcher.SendAsync(alert);

                    _attackActive = true;
                    _consecutiveNormalWindows = 0;

                    // Don't clear ML buffer on signature hit — let ML
                    // process the same traffic for its own classification.
                    // The old code cleared the buffer, preventing ML from
                    // seeing attack traffic when signatures fired first.
                }
                else
                {
                    AddToBuffer(packet);
                }
            }
            else
            {
                AddToBuffer(packet);
            }
        }
    }

    private async Task MlWindowTimerLoop(CancellationToken ct)
    {
        _logger.LogInformation("[ML-TIMER] Background timer started — fires every {Sec}s", MlWindowSeconds);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(MlWindowSeconds), ct);
                await ProcessMlWindow();
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ML-TIMER] Error in ML window processing");
            }
        }
    }

    private async Task ProcessMlWindow()
    {
        List<PacketHeaders> windowPackets;

        lock (_bufferLock)
        {
            windowPackets = new List<PacketHeaders>(_mlBuffer);
            _mlBuffer.Clear();
            _windowStart = DateTime.UtcNow;
        }

        // ── No traffic in this window ────────────────────────────
        if (windowPackets.Count == 0)
        {
            if (_attackActive)
            {
                _consecutiveNormalWindows++;
                _logger.LogDebug("[ML] Empty window #{Cnt} — no traffic", _consecutiveNormalWindows);

                if (_consecutiveNormalWindows >= EmptyWindowsBeforeClear)
                {
                    await SendClearSignal();
                    _attackActive = false;
                    _consecutiveNormalWindows = 0;
                    _logger.LogInformation("[ML] Attack ended — dashboard cleared (empty windows)");
                }
            }
            return;
        }

        // ── Traffic exists → extract features and predict ────────
        try
        {
            var features = _featureExtractor.Extract(windowPackets);
            var csv = _csvSerializer.WriteRow(features);
            var mlResult = await _mlForwarder.ForwardAsync(csv);

            if (mlResult.IsAttack)
            {
                _attackActive = true;
                _consecutiveNormalWindows = 0;

                var firstPkt = windowPackets[0];
                var alert = new Alert
                {
                    Timestamp = DateTime.UtcNow,
                    Msg = mlResult.AttackType ?? "UNKNOWN",
                    SrcIp = firstPkt.SrcIp,
                    DstIp = firstPkt.DstIp,
                    SrcPort = firstPkt.SrcPort,
                    DstPort = firstPkt.DstPort,
                    Protocol = firstPkt.Protocol,
                    DetectionSource = "ML",
                    Priority = mlResult.AttackType switch
                    {
                        "DOS" => 1,
                        "ARP" => 2,
                        "BRUTE" => 2,
                        "RECON" => 3,
                        _ => 4
                    },
                    AttackSubtype = mlResult.AttackSubtype,
                    ClassDescription = mlResult.AttackType switch
                    {
                        "DOS" => $"DoS Attack ({mlResult.AttackSubtype ?? "volumetric"})",
                        "RECON" => "Reconnaissance Detected",
                        "BRUTE" => "Brute Force Detected",
                        "ARP" => "ARP Spoofing Detected",
                        _ => "ML Detection"
                    },
                };

                _logger.LogWarning("[ML] {Type} ({Sub}) | {Src}→{Dst}:{Port} | conf={Conf:P0} | buf={Cnt}",
                    mlResult.AttackType, mlResult.AttackSubtype ?? "N/A",
                    firstPkt.SrcIp, firstPkt.DstIp, firstPkt.DstPort,
                    mlResult.Confidence, windowPackets.Count);

                await _alertDispatcher.SendAsync(alert);
            }
            else
            {
                // ── Normal prediction ────────────────────────────
                if (_attackActive)
                {
                    _consecutiveNormalWindows++;
                    _logger.LogInformation("[ML] NORMAL (window #{Cnt}/{Need}) | buf={Buf}",
                        _consecutiveNormalWindows, EmptyWindowsBeforeClear, windowPackets.Count);

                    if (_consecutiveNormalWindows >= EmptyWindowsBeforeClear)
                    {
                        await SendClearSignal();
                        _attackActive = false;
                        _consecutiveNormalWindows = 0;
                        _logger.LogInformation("[ML] Attack ended — dashboard cleared (normal windows)");
                    }
                }
                else
                {
                    _logger.LogDebug("[ML] NORMAL traffic | buf={Cnt}", windowPackets.Count);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "ML prediction failed. buf={Cnt}", windowPackets.Count);
        }
    }

    private async Task SendClearSignal()
    {
        try
        {
            var clearAlert = new Alert
            {
                Timestamp = DateTime.UtcNow,
                Msg = "NORMAL",
                DetectionSource = "ML",
            };
            await _alertDispatcher.SendAsync(clearAlert);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send CLEAR signal");
        }
    }

    private void AddToBuffer(PacketHeaders packet)
    {
        lock (_bufferLock)
        {
            if (_mlBuffer.Count < MaxBufferSize)
                _mlBuffer.Add(packet);
        }
    }

    /// <summary>
    /// Periodically clean up expired SID cooldown entries to prevent memory growth.
    /// </summary>
    private async Task SidCooldownCleanupLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMinutes(5), ct);
                var cutoff = DateTime.UtcNow.AddSeconds(-SidCooldownSeconds * 2);
                foreach (var key in _sidLastFired.Keys)
                {
                    if (_sidLastFired.TryGetValue(key, out var ts) && ts < cutoff)
                        _sidLastFired.TryRemove(key, out _);
                }
            }
            catch (OperationCanceledException) { break; }
            catch { /* ignore cleanup errors */ }
        }
    }
}


