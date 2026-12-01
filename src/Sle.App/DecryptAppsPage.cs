using Sle.App.Services;
using Sle.Core.Storage;

namespace Sle.App;

/// <summary>
/// Android only: the applications whose HTTPS traffic may be decrypted. Only apps that already showed
/// up in a capture are listed, so no package-visibility permission is needed, and everything left
/// unticked keeps flowing untouched — which is what keeps apps that reject user-added certificates
/// working normally.
/// </summary>
public sealed class DecryptAppsPage : ContentPage
{
    private readonly List<(string Package, Switch Toggle)> _rows = new();

    public DecryptAppsPage()
    {
        Title = "Apps to decrypt";
        BackgroundColor = Color.FromArgb("#0B1F2A");

        var selected = new HashSet<string>(CaptureHub.Settings.DecryptPackages, StringComparer.Ordinal);

        var apps = CaptureStore.Shared.Snapshot()
            .Where(record => !string.IsNullOrWhiteSpace(record.ProcessId))
            .GroupBy(record => record.ProcessId!, StringComparer.Ordinal)
            .Select(group => new
            {
                Package = group.Key,
                App = group.Select(record => record.Application)
                    .FirstOrDefault(name => !string.IsNullOrWhiteSpace(name)) ?? group.Key
            })
            .OrderBy(app => app.App, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

        var layout = new VerticalStackLayout { Spacing = 6, Padding = new Thickness(20, 16) };

        layout.Children.Add(new Label
        {
            Text = "Only the apps you tick are decrypted. Everything else keeps its streams exactly " +
                   "as they are, which matters for apps that refuse user-installed certificates.",
            FontSize = 13,
            TextColor = Color.FromArgb("#9CC2D4")
        });

        if (apps.Count == 0)
        {
            layout.Children.Add(new Label
            {
                Text = "No applications captured yet. Start a capture, open the app you want to " +
                       "decrypt, then come back here.",
                FontSize = 14,
                TextColor = Color.FromArgb("#5F8395"),
                Margin = new Thickness(0, 12)
            });
        }

        foreach (var app in apps)
        {
            var toggle = new Switch
            {
                IsToggled = selected.Contains(app.Package),
                OnColor = Color.FromArgb("#1F7A4D"),
                ThumbColor = Colors.White,
                VerticalOptions = LayoutOptions.Center
            };

            var text = new VerticalStackLayout { Spacing = 1 };
            text.Children.Add(new Label
            {
                Text = app.App,
                FontSize = 15,
                TextColor = Color.FromArgb("#E9F4F9")
            });
            text.Children.Add(new Label
            {
                Text = app.Package,
                FontSize = 11,
                TextColor = Color.FromArgb("#7FA8BC")
            });

            var row = new Grid { Padding = new Thickness(0, 4), ColumnSpacing = 12 };
            row.Add(text, 0);
            row.Add(toggle, 1);

            layout.Children.Add(row);
            _rows.Add((app.Package, toggle));
        }

        var done = new Button
        {
            Text = "Done",
            BackgroundColor = Color.FromArgb("#1F7A4D"),
            TextColor = Colors.White,
            CornerRadius = 8,
            Padding = new Thickness(24, 10),
            Margin = new Thickness(0, 16, 0, 0)
        };

        done.Clicked += async (_, _) =>
        {
            CaptureHub.SetDecryptPackages(_rows
                .Where(row => row.Toggle.IsToggled)
                .Select(row => row.Package));

            await Navigation.PopModalAsync();
        };

        layout.Children.Add(done);

        Content = new ScrollView { Content = layout };
    }
}
