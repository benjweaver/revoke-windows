using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Revoke.Core;
using Windows.Foundation;
using Windows.Graphics;
using Windows.System;

namespace Revoke;

public enum AccessPromptChoice { No, Allow, KeepOn }

/// <summary>
/// A topmost confirmation window for link prompts and access requests. No is always the
/// default, and long links open at line 1 in a scrollable monospaced box.
/// </summary>
public sealed partial class PromptWindow : Window
{
    readonly TaskCompletionSource<AccessPromptChoice> result = new();
    bool answered;

    PromptWindow(string header, string? detail, string detailName, bool monospaceDetail, string body, string? question,
        string allowButtonText = "Yes", bool offerKeepOn = false)
    {
        InitializeComponent();
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "icon.ico"));
        AppWindow.TitleBar.PreferredTheme = TitleBarTheme.UseDefaultAppMode;
        if (AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsAlwaysOnTop = true;
            presenter.IsMinimizable = false;
            presenter.IsMaximizable = false;
            presenter.IsResizable = false;
        }

        HeaderText.Text = header;
        if (detail is not null)
        {
            DetailBox.Text = detail;
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(DetailBox, detailName);
            DetailBox.FontFamily = new Microsoft.UI.Xaml.Media.FontFamily(monospaceDetail ? "Consolas" : "Segoe UI Variable");
            DetailBox.Visibility = Visibility.Visible;
        }
        BodyText.Text = body;
        if (question is not null)
        {
            QuestionText.Text = question;
            QuestionText.Visibility = Visibility.Visible;
        }
        YesButton.Content = allowButtonText;
        KeepOnButton.Visibility = offerKeepOn ? Visibility.Visible : Visibility.Collapsed;

        Root.KeyDown += (_, e) =>
        {
            if (e.Key == VirtualKey.Escape)
            {
                e.Handled = true;
                Finish(AccessPromptChoice.No);
            }
        };
        Closed += (_, _) =>
        {
            if (!answered) result.TrySetResult(AccessPromptChoice.No);
        };
        // Runs after the first layout, and again if anything in the prompt changes height.
        Root.SizeChanged += (_, e) => FitAndCenter(e.NewSize);
        Root.Loaded += (_, _) =>
        {
            if (DetailBox.Visibility == Visibility.Visible)
            {
                DetailBox.Select(0, 0);
            }
            NoButton.Focus(FocusState.Programmatic);
        };
    }

    public static Task<bool> AskLinkAsync(LinkPrompt prompt)
    {
        var header = prompt.Handler.IsFile
            ? $"{prompt.Who} wants to open this file in {prompt.AppName}:"
            : $"{prompt.Who} wants to open {prompt.AppName} with this link:";

        var warning = prompt.Handler.IsFile
            ? $"Open it only if you just opened it yourself. A file can carry instructions for {prompt.AppName}."
            : $"Open it only if you just clicked it yourself. A link can carry instructions for {prompt.AppName}, like a prompt for it to run.";

        if (prompt.Shown.IsLong)
        {
            warning += $" This {(prompt.Handler.IsFile ? "path" : "link")} is long. Scroll through all of it before you decide.";
        }
        if (prompt.Shown.Omitted > 0)
        {
            warning += $"\n\nThe {(prompt.Handler.IsFile ? "path" : "link")} was cut after {Links.HardLimit:N0} characters ({prompt.Shown.Omitted:N0} left out).";
        }

        var window = new PromptWindow(header, prompt.Shown.Text, prompt.Handler.IsFile ? "The file's path" : "The link", monospaceDetail: true, warning, $"Open {prompt.AppName}?");
        window.Activate();
        return window.result.Task.ContinueWith(t => t.Result == AccessPromptChoice.Allow, TaskScheduler.Default);
    }

    public static Task<AccessPromptChoice> AskAccessAsync(string header, string? reason, string body,
        string? question = null, string allowButtonText = "Yes", bool offerKeepOn = false)
    {
        var window = new PromptWindow(header, reason, "The reason it gave", monospaceDetail: false, body, question, allowButtonText, offerKeepOn);
        window.Activate();
        return window.result.Task;
    }

    /// <summary>Fits the window's client area, which leaves out the title bar and borders,
    /// to the laid-out content, so nothing in the prompt is cut off.</summary>
    void FitAndCenter(Size content)
    {
        var hwnd = Microsoft.UI.Win32Interop.GetWindowFromWindowId(AppWindow.Id);
        var scale = GetDpiForWindow(hwnd) / 96.0;
        AppWindow.ResizeClient(new SizeInt32(
            (int)Math.Ceiling(content.Width * scale), (int)Math.Ceiling(content.Height * scale)));
        var size = AppWindow.Size;
        var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        AppWindow.Move(new PointInt32(
            area.X + (area.Width - size.Width) / 2, area.Y + (area.Height - size.Height) / 2));
    }

    void No_Click(object sender, RoutedEventArgs e) => Finish(AccessPromptChoice.No);

    void Yes_Click(object sender, RoutedEventArgs e) => Finish(AccessPromptChoice.Allow);

    void KeepOn_Click(object sender, RoutedEventArgs e) => Finish(AccessPromptChoice.KeepOn);

    void Finish(AccessPromptChoice choice)
    {
        if (answered) return;
        answered = true;
        result.TrySetResult(choice);
        Close();
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint hwnd);
}
