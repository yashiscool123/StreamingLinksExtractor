using Android.App;
using Android.Content;
using Android.Net;
using Android.OS;
using Android.Provider;
using Microsoft.Maui.ApplicationModel;

namespace Sle.App.Services;

public static partial class FolderPickerService
{
    private static Task<string?> PickAndroidAsync()
    {
        var intent = new Intent(Intent.ActionOpenDocumentTree);
        intent.AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.GrantWriteUriPermission |
                        ActivityFlags.GrantPersistableUriPermission);
        intent.PutExtra("android.content.extra.SHOW_ADVANCED", true);

        var activity = MainActivity.Current;
        if (activity is null) return Task.FromResult<string?>(null);

        var tcs = new TaskCompletionSource<string?>();
        MainActivity.FolderSelection = tcs;
        activity.StartActivityForResult(intent, MainActivity.RequestFolder);
        return tcs.Task;
    }
}

/// <summary>Turns a SAF tree Uri into a plain filesystem path we can write a CSV into.</summary>
public static class AndroidFolderPicker
{
    /// <summary>Asks for "all files access" on API 30+ (needed to write outside app-private dirs).</summary>
    public static bool HasAllFilesAccess()
    {
        if (Build.VERSION.SdkInt < BuildVersionCodes.R) return true;
        return Android.OS.Environment.IsExternalStorageManager;
    }

    public static void RequestAllFilesAccess()
    {
        var activity = MainActivity.Current;
        if (activity is null) return;

        if (Build.VERSION.SdkInt < BuildVersionCodes.R) return;

        try
        {
            var appIntent = new Intent(Settings.ActionManageAppAllFilesAccessPermission,
                global::Android.Net.Uri.Parse("package:" + activity.PackageName));
            activity.StartActivity(appIntent);
        }
        catch (Exception)
        {
            try
            {
                activity.StartActivity(new Intent(Settings.ActionManageAllFilesAccessPermission));
            }
            catch (Exception)
            {
                // The firmware has no such screen; writes will report their own error.
            }
        }
    }

    public static string? ResolveTreePath(Intent? data)
    {
        var uri = data?.Data;
        if (uri is null) return null;

        // content://com.android.externalstorage.documents/tree/primary%3ADownload%2FSub
        var path = uri.Path;
        if (path is null) return null;

        const string marker = "/tree/";
        var index = path.IndexOf(marker, StringComparison.Ordinal);
        if (index < 0) return null;

        var documentId = global::Android.Net.Uri.Decode(path[(index + marker.Length)..]);
        if (documentId is null) return null;

        var colon = documentId.IndexOf(':');
        if (colon < 0) return null;

        var volume = documentId[..colon];
        var relative = documentId[(colon + 1)..];

        string root;
        if (volume.Equals("primary", StringComparison.OrdinalIgnoreCase))
        {
            var primary = Android.OS.Environment.ExternalStorageDirectory?.AbsolutePath;
            if (string.IsNullOrEmpty(primary)) return null;
            root = primary;
        }
        else
        {
            root = "/storage/" + volume;
        }

        var full = string.IsNullOrEmpty(relative) ? root : Path.Combine(root, relative);
        return Directory.Exists(full) ? full : root;
    }
}
