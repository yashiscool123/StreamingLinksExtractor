using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Sle.App.Services;

public static partial class FolderPickerService
{
    private static async Task<string?> PickWindowsAsync()
    {
        var picker = new FolderPicker();
        picker.SuggestedStartLocation = PickerLocationId.Downloads;
        picker.FileTypeFilter.Add("*");

        var window = Microsoft.Maui.Controls.Application.Current?.Windows.FirstOrDefault();
        var platformWindow = window?.Handler?.PlatformView as Microsoft.UI.Xaml.Window;
        if (platformWindow is not null)
        {
            var hwnd = WindowNative.GetWindowHandle(platformWindow);
            InitializeWithWindow.Initialize(picker, hwnd);
        }

        var folder = await picker.PickSingleFolderAsync();
        return folder?.Path;
    }
}
