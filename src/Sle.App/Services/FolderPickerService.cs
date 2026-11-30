namespace Sle.App.Services;

public static partial class FolderPickerService
{
    /// <summary>Returns the chosen folder path, or null when the user cancelled.</summary>
    public static async Task<string?> PickAsync()
    {
#if ANDROID
        return await PickAndroidAsync();
#elif WINDOWS
        return await PickWindowsAsync();
#else
        await Task.CompletedTask;
        return null;
#endif
    }
}
