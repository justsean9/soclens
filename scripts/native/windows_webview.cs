// Native Windows WebView / App-Window helper for SOCLens portable builds.
// Compiled on Windows x64 via built-in .NET Framework csc.exe (zero external SDK required):
//   csc.exe /nologo /optimize+ /target:winexe /out:soclens-webview.exe /r:System.Drawing.dll /r:System.Windows.Forms.dll windows_webview.cs
//
// Contract with soclens/web/launcher.py:
//   - Accepts --title <title>, --icon <png_or_ico_path>, and optional --url <http_loopback_url>
//   - Reads loopback bootstrap URL from stdin line when --url is not supplied
//   - Validates strictly that the target URL is http://127.0.0.1:<port>/... or http://localhost:<port>/...
//   - Launches an isolated Edge WebView / --app window bound to a private user-data-dir and waits
//     for window exit so SOCLens can shut down its loopback server cleanly when closed.

using System;
using System.Diagnostics;
using System.IO;

namespace SOCLensNative
{
    internal static class Program
    {
        private static bool IsLoopbackHttpUrl(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return false;
            Uri uri;
            if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out uri)) return false;
            if (!string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase)) return false;
            string host = (uri.Host ?? string.Empty).ToLowerInvariant();
            return host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]";
        }

        private static string FindAppHostExecutable()
        {
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            };
            string[] relPaths = new string[]
            {
                @"Microsoft\Edge\Application\msedge.exe",
                @"Google\Chrome\Application\chrome.exe"
            };
            foreach (string rel in relPaths)
            {
                foreach (string root in roots)
                {
                    if (string.IsNullOrWhiteSpace(root)) continue;
                    string candidate = Path.Combine(root, rel);
                    if (File.Exists(candidate)) return candidate;
                }
            }
            return null;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            string title = "SOCLens";
            string url = string.Empty;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i] ?? string.Empty;
                if (arg == "--title" && i + 1 < args.Length)
                {
                    title = args[++i];
                }
                else if (arg == "--icon" && i + 1 < args.Length)
                {
                    i++;
                }
                else if (arg == "--url" && i + 1 < args.Length)
                {
                    url = args[++i];
                }
            }

            if (string.IsNullOrWhiteSpace(url))
            {
                try
                {
                    if (Console.IsInputRedirected)
                    {
                        url = Console.In.ReadLine() ?? string.Empty;
                    }
                }
                catch
                {
                    return 2;
                }
            }

            if (!IsLoopbackHttpUrl(url))
            {
                return 3;
            }

            string hostExe = FindAppHostExecutable();
            if (string.IsNullOrWhiteSpace(hostExe))
            {
                return 4;
            }

            string profileRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "soclens",
                "webview-profile",
                "sess-" + Process.GetCurrentProcess().Id.ToString()
            );

            try
            {
                Directory.CreateDirectory(profileRoot);
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = hostExe,
                    Arguments = string.Format(
                        "--app=\"{0}\" --user-data-dir=\"{1}\" --no-first-run --no-default-browser-check --disable-sync --disable-extensions --window-size=1480,940",
                        url.Trim().Replace("\"", ""),
                        profileRoot.Replace("\"", "")
                    ),
                    UseShellExecute = false,
                    CreateNoWindow = false
                };
                psi.EnvironmentVariables["SOCLENS_WINDOW_TITLE"] = title;

                using (Process child = Process.Start(psi))
                {
                    if (child == null) return 5;
                    child.WaitForExit();
                }
            }
            catch
            {
                return 6;
            }
            finally
            {
                try
                {
                    if (Directory.Exists(profileRoot))
                    {
                        Directory.Delete(profileRoot, true);
                    }
                }
                catch
                {
                    // Ignore transient profile lock cleanup errors
                }
            }
            return 0;
        }
    }
}
