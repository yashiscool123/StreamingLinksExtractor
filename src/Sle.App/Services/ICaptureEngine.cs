using Sle.Core.Models;

namespace Sle.App.Services;

/// <summary>
/// A platform capture engine. Every captured URL is pushed to the sink exactly once.
/// </summary>
public interface ICaptureEngine
{
    string Name { get; }

    /// <summary>True while the engine is actually intercepting traffic.</summary>
    bool IsRunning { get; }

    Task StartAsync(Action<CaptureRecord> sink);

    Task StopAsync();
}
