using Sle.App.Services;
using Sle.Core.Configuration;

namespace Sle.App;

public partial class App : Application
{
    public App()
    {
        InitializeComponent();

        var store = SettingsStore.CreateDefault(FileSystem.AppDataDirectory);
        CaptureHub.Initialize(store, PlatformEngine.DefaultDownloadFolder);
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var window = new Window(new MainPage())
        {
            Title = "Streaming Link Extractor"
        };

#if WINDOWS
        window.Width = 1180;
        window.Height = 820;
        window.MinimumWidth = 900;
        window.MinimumHeight = 600;

        // The task must keep running until Stop is pressed: refuse to close the window while
        // capture is active and tell the user why.
        window.HandlerChanged += (_, _) =>
        {
            if (window.Handler?.PlatformView is not Microsoft.Maui.MauiWinUIWindow native) return;

            native.AppWindow.Closing += (_, args) =>
            {
                if (!CaptureHub.IsRunning) return;

                args.Cancel = true;
                MainThread.BeginInvokeOnMainThread(async () =>
                {
                    if (window.Page is Page page)
                        await page.DisplayAlertAsync("Capture is running",
                            "Press Stop before closing, so the CSV is finalised.", "OK");
                });
            };
        };
#endif

        return window;
    }
}
