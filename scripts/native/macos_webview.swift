import Cocoa
import Foundation
import WebKit

private let kAppTitle = "SOCLens"
private let kDefaultWidth: CGFloat = 1440
private let kDefaultHeight: CGFloat = 900
private let kMinWidth: CGFloat = 960
private let kMinHeight: CGFloat = 640

private let kDesktopValueFlags: Set<String> = [
    "--workspace",
    "--host",
    "--port",
    "--timezone",
    "--ca-bundle",
]

private let kDesktopBoolFlags: Set<String> = [
    "--admin",
    "--insecure",
    "--dry-run",
    "--no-browser",
    "--no-secret-store",
]

private func filterPsnArgs(_ args: [String]) -> [String] {
    args.filter { !$0.hasPrefix("-psn_") }
}

private func shouldLaunchNativeWindow(_ rawArgs: [String]) -> Bool {
    let args = filterPsnArgs(rawArgs)
    var i = 0
    while i < args.count {
        let token = args[i]
        if token == "--no-browser" || token == "--dry-run" {
            return false
        }
        if kDesktopBoolFlags.contains(token) {
            i += 1
            continue
        }
        if let eqIdx = token.firstIndex(of: "=") {
            let key = String(token[..<eqIdx])
            if kDesktopValueFlags.contains(key) {
                i += 1
                continue
            }
            return false
        }
        if kDesktopValueFlags.contains(token) {
            i += 2
            continue
        }
        return false
    }
    return true
}

private func execBackendDirectly(backendPath: String, rawArgs: [String]) -> Never {
    var cArgs: [UnsafeMutablePointer<CChar>?] = [strdup(backendPath)]
    for arg in rawArgs {
        cArgs.append(strdup(arg))
    }
    cArgs.append(nil)
    execv(backendPath, &cArgs)
    perror("Failed to exec SOCLensBackend")
    _exit(127)
}

private func defaultWorkspaceLogPath(for args: [String]) -> String {
    var idx = 0
    while idx < args.count {
        let arg = args[idx]
        if arg == "--workspace", idx + 1 < args.count {
            return (args[idx + 1] as NSString).appendingPathComponent("logs/desktop_app.log")
        }
        if arg.hasPrefix("--workspace=") {
            let val = String(arg.dropFirst("--workspace=".count))
            return (val as NSString).appendingPathComponent("logs/desktop_app.log")
        }
        idx += 1
    }
    if let envHome = ProcessInfo.processInfo.environment["SOCLENS_HOME"], !envHome.isEmpty {
        return (envHome as NSString).appendingPathComponent("logs/desktop_app.log")
    }
    let home = NSHomeDirectory()
    return "\(home)/Library/Application Support/soclens/workspace/logs/desktop_app.log"
}

private func parseReadyURL(from line: String) -> URL? {
    guard let data = line.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let urlStr = obj["url"] as? String,
          let url = URL(string: urlStr)
    else {
        return nil
    }
    return url
}

private func isInternalAppURL(_ url: URL, allowedHost: String?, allowedPort: Int?) -> Bool {
    guard let scheme = url.scheme?.lowercased() else { return false }
    if scheme == "about" || scheme == "blob" || scheme == "data" {
        return true
    }
    guard scheme == "http" || scheme == "https" else { return false }
    let host = url.host?.lowercased() ?? ""
    guard host == "127.0.0.1" || host == "localhost" || host == allowedHost?.lowercased() else {
        return false
    }
    if let expectedPort = allowedPort, let actualPort = url.port {
        return actualPort == expectedPort
    }
    return allowedPort == nil || url.port == nil
}

final class SOCLensAppDelegate: NSObject,
    NSApplicationDelegate,
    NSWindowDelegate,
    WKNavigationDelegate,
    WKUIDelegate,
    WKDownloadDelegate
{
    private let backendPath: String
    private let desktopArgs: [String]
    private var window: NSWindow!
    private var webView: WKWebView!
    private var loadingOverlay: NSView!
    private var spinner: NSProgressIndicator!
    private var backendProcess: Process?
    private var expectedHost: String?
    private var expectedPort: Int?
    private var initialURL: URL?
    private var didReceiveReady = false
    private var isQuitting = false
    private var stderrChunks: [String] = []
    private let stderrLock = NSLock()
    private var activeDownloads: [ObjectIdentifier: WKDownload] = [:]

    init(backendPath: String, desktopArgs: [String]) {
        self.backendPath = backendPath
        self.desktopArgs = filterPsnArgs(desktopArgs)
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMenus()
        setupWindow()
        loadBundleIcon()
        startBackend()
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            window.makeKeyAndOrderFront(nil)
        } else {
            window.makeKeyAndOrderFront(nil)
        }
        NSApp.activate(ignoringOtherApps: true)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        isQuitting = true
        stopBackend()
    }

    private func loadBundleIcon() {
        if let iconPath = Bundle.main.path(forResource: "SOCLens", ofType: "icns"),
           let iconImage = NSImage(contentsOfFile: iconPath)
        {
            NSApp.applicationIconImage = iconImage
        }
    }

    private func setupMenus() {
        let mainMenu = NSMenu()

        // App Menu
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appItem.submenu = appMenu
        appMenu.addItem(withTitle: "About \(kAppTitle)", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "Hide \(kAppTitle)", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = NSMenuItem(title: "Hide Others", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(hideOthers)
        appMenu.addItem(withTitle: "Show All", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "Quit \(kAppTitle)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        // Edit Menu (enables Cmd+C/V/X/A/Z in WKWebView)
        let editItem = NSMenuItem()
        mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: "Edit")
        editItem.submenu = editMenu
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = NSMenuItem(title: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redoItem)
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        // View Menu
        let viewItem = NSMenuItem()
        mainMenu.addItem(viewItem)
        let viewMenu = NSMenu(title: "View")
        viewItem.submenu = viewMenu
        viewMenu.addItem(withTitle: "Refresh Page Data", action: #selector(refreshPageData(_:)), keyEquivalent: "r")
        let hardReload = NSMenuItem(title: "Reload Window", action: #selector(reloadPage(_:)), keyEquivalent: "R")
        hardReload.keyEquivalentModifierMask = [.command, .shift]
        viewMenu.addItem(hardReload)
        viewMenu.addItem(NSMenuItem.separator())
        viewMenu.addItem(withTitle: "Actual Size", action: #selector(resetZoom(_:)), keyEquivalent: "0")
        viewMenu.addItem(withTitle: "Zoom In", action: #selector(zoomIn(_:)), keyEquivalent: "=")
        viewMenu.addItem(withTitle: "Zoom Out", action: #selector(zoomOut(_:)), keyEquivalent: "-")

        // Window Menu
        let winItem = NSMenuItem()
        mainMenu.addItem(winItem)
        let winMenu = NSMenu(title: "Window")
        winItem.submenu = winMenu
        winMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "Zoom", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        winMenu.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenu.addItem(NSMenuItem.separator())
        winMenu.addItem(withTitle: "Bring All to Front", action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        NSApp.windowsMenu = winMenu

        NSApp.mainMenu = mainMenu
    }

    private func setupWindow() {
        let contentRect = NSRect(x: 0, y: 0, width: kDefaultWidth, height: kDefaultHeight)
        let style: NSWindow.StyleMask = [.titled, .closable, .miniaturizable, .resizable]
        window = NSWindow(contentRect: contentRect, styleMask: style, backing: .buffered, defer: false)
        window.title = kAppTitle
        window.minSize = NSSize(width: kMinWidth, height: kMinHeight)
        window.backgroundColor = NSColor(srgbRed: 0.043, green: 0.067, blue: 0.125, alpha: 1.0)
        window.appearance = NSAppearance(named: .darkAqua)
        window.center()
        window.setFrameAutosaveName("SOCLensMainWindow")
        window.delegate = self
        window.isReleasedWhenClosed = false

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.preferences.javaScriptCanOpenWindowsAutomatically = true

        webView = WKWebView(frame: contentRect, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        if #available(macOS 13.3, *) {
            webView.isInspectable = true
        }

        let container = NSView(frame: contentRect)
        container.autoresizingMask = [.width, .height]
        container.wantsLayer = true
        container.layer?.backgroundColor = NSColor(srgbRed: 0.043, green: 0.067, blue: 0.125, alpha: 1.0).cgColor

        webView.frame = container.bounds
        container.addSubview(webView)

        loadingOverlay = NSView(frame: container.bounds)
        loadingOverlay.autoresizingMask = [.width, .height]
        loadingOverlay.wantsLayer = true
        loadingOverlay.layer?.backgroundColor = NSColor(srgbRed: 0.043, green: 0.067, blue: 0.125, alpha: 1.0).cgColor

        spinner = NSProgressIndicator()
        spinner.style = .spinning
        spinner.controlSize = .regular
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.startAnimation(nil)

        let label = NSTextField(labelWithString: "Starting SOCLens...")
        label.textColor = NSColor(srgbRed: 0.796, green: 0.835, blue: 0.882, alpha: 1.0)
        label.font = NSFont.systemFont(ofSize: 13, weight: .medium)
        label.translatesAutoresizingMaskIntoConstraints = false

        loadingOverlay.addSubview(spinner)
        loadingOverlay.addSubview(label)
        NSLayoutConstraint.activate([
            spinner.centerXAnchor.constraint(equalTo: loadingOverlay.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: loadingOverlay.centerYAnchor, constant: -14),
            label.centerXAnchor.constraint(equalTo: loadingOverlay.centerXAnchor),
            label.topAnchor.constraint(equalTo: spinner.bottomAnchor, constant: 12),
        ])

        container.addSubview(loadingOverlay)
        window.contentView = container
        window.makeKeyAndOrderFront(nil)
    }

    private func startBackend() {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: backendPath)
        proc.arguments = ["--desktop-url-stdout"] + desktopArgs

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe
        backendProcess = proc

        stderrPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            if let text = String(data: data, encoding: .utf8), !text.isEmpty {
                self?.appendStderr(text)
            }
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let reader = stdoutPipe.fileHandleForReading
            var buffer = Data()
            while true {
                let chunk = reader.availableData
                if chunk.isEmpty {
                    break
                }
                buffer.append(chunk)
                while let nlRange = buffer.range(of: Data([0x0A])) {
                    let lineData = buffer.subdata(in: 0..<nlRange.lowerBound)
                    buffer.removeSubrange(0..<nlRange.upperBound)
                    if let line = String(data: lineData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                       let url = parseReadyURL(from: line)
                    {
                        DispatchQueue.main.async { [weak self] in
                            self?.handleReadyURL(url)
                        }
                    }
                }
            }
        }

        proc.terminationHandler = { [weak self] terminated in
            DispatchQueue.main.async { [weak self] in
                guard let self = self else { return }
                if self.isQuitting { return }
                if !self.didReceiveReady && terminated.terminationStatus == 0 {
                    NSApp.terminate(nil)
                    return
                }
                if !self.didReceiveReady || terminated.terminationStatus != 0 {
                    let detail = self.collectStderrSnippet()
                    let logPath = defaultWorkspaceLogPath(for: self.desktopArgs)
                    let alert = NSAlert()
                    alert.alertStyle = .critical
                    alert.messageText = "\(kAppTitle) failed to start"
                    alert.informativeText = detail.isEmpty
                        ? "The local SOCLens server exited unexpectedly (status \(terminated.terminationStatus)).\n\nLog file: \(logPath)"
                        : "\(detail)\n\nLog file: \(logPath)"
                    alert.runModal()
                    NSApp.terminate(nil)
                }
            }
        }

        do {
            try proc.run()
        } catch {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = "\(kAppTitle) could not start backend"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            NSApp.terminate(nil)
        }
    }

    private func appendStderr(_ text: String) {
        stderrLock.lock()
        defer { stderrLock.unlock() }
        stderrChunks.append(text)
        if stderrChunks.count > 40 {
            stderrChunks.removeFirst(stderrChunks.count - 40)
        }
    }

    private func collectStderrSnippet() -> String {
        stderrLock.lock()
        let combined = stderrChunks.joined()
        stderrLock.unlock()
        return combined.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func handleReadyURL(_ url: URL) {
        guard !didReceiveReady else { return }
        didReceiveReady = true
        initialURL = url
        expectedHost = url.host
        expectedPort = url.port
        webView.load(URLRequest(url: url))
    }

    private func stopBackend() {
        guard let proc = backendProcess, proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(2.5)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
    }

    @objc private func refreshPageData(_ sender: Any?) {
        let js = """
        (function() {
          if (window.SOCLensShell && typeof window.SOCLensShell.refreshCurrentView === 'function') {
            window.SOCLensShell.refreshCurrentView({ force: true });
            return 'app';
          }
          return 'fallback';
        })()
        """
        webView.evaluateJavaScript(js) { [weak self] result, _ in
            if (result as? String) != "app" {
                self?.reloadPage(nil)
            }
        }
    }

    @objc private func reloadPage(_ sender: Any?) {
        if webView.url != nil {
            webView.reload()
        } else if let url = initialURL {
            webView.load(URLRequest(url: url))
        }
    }

    @objc private func resetZoom(_ sender: Any?) {
        webView.pageZoom = 1.0
    }

    @objc private func zoomIn(_ sender: Any?) {
        webView.pageZoom = min(2.0, webView.pageZoom + 0.1)
    }

    @objc private func zoomOut(_ sender: Any?) {
        webView.pageZoom = max(0.6, webView.pageZoom - 0.1)
    }

    // MARK: - WKNavigationDelegate

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        spinner.stopAnimation(nil)
        loadingOverlay.isHidden = true
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let targetURL = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }
        if navigationAction.shouldPerformDownload {
            decisionHandler(.download)
            return
        }
        if navigationAction.targetFrame == nil || !isInternalAppURL(targetURL, allowedHost: expectedHost, allowedPort: expectedPort) {
            if let scheme = targetURL.scheme?.lowercased(), scheme == "http" || scheme == "https" {
                NSWorkspace.shared.open(targetURL)
                decisionHandler(.cancel)
                return
            }
        }
        decisionHandler(.allow)
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationResponse: WKNavigationResponse,
        decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void
    ) {
        if !navigationResponse.canShowMIMEType {
            decisionHandler(.download)
            return
        }
        if let http = navigationResponse.response as? HTTPURLResponse,
           let disp = http.value(forHTTPHeaderField: "Content-Disposition")?.lowercased(),
           disp.contains("attachment")
        {
            decisionHandler(.download)
            return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
        activeDownloads[ObjectIdentifier(download)] = download
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
        activeDownloads[ObjectIdentifier(download)] = download
    }

    // MARK: - WKDownloadDelegate

    func download(
        _ download: WKDownload,
        decideDestinationUsing response: URLResponse,
        suggestedFilename: String,
        completionHandler: @escaping (URL?) -> Void
    ) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename.isEmpty ? "soclens-export" : suggestedFilename
        if let downloadsDir = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first {
            panel.directoryURL = downloadsDir
        }
        panel.beginSheetModal(for: window) { result in
            completionHandler(result == .OK ? panel.url : nil)
        }
    }

    func downloadDidFinish(_ download: WKDownload) {
        activeDownloads.removeValue(forKey: ObjectIdentifier(download))
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        activeDownloads.removeValue(forKey: ObjectIdentifier(download))
    }

    // MARK: - WKUIDelegate

    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = navigationAction.request.url {
            if isInternalAppURL(url, allowedHost: expectedHost, allowedPort: expectedPort) {
                webView.load(navigationAction.request)
            } else {
                NSWorkspace.shared.open(url)
            }
        }
        return nil
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping () -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = kAppTitle
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.beginSheetModal(for: window) { _ in
            completionHandler()
        }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (Bool) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = kAppTitle
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: window) { response in
            completionHandler(response == .alertFirstButtonReturn)
        }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptTextInputPanelWithPrompt prompt: String,
        defaultText: String?,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (String?) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = kAppTitle
        alert.informativeText = prompt
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        let input = NSTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        input.stringValue = defaultText ?? ""
        alert.accessoryView = input
        alert.beginSheetModal(for: window) { response in
            completionHandler(response == .alertFirstButtonReturn ? input.stringValue : nil)
        }
    }
}

private let exePath = CommandLine.arguments.first ?? Bundle.main.executablePath ?? ""
private let exeDir = (exePath as NSString).deletingLastPathComponent
private let backendPath = (exeDir as NSString).appendingPathComponent("SOCLensBackend")
private let rawArgs = Array(CommandLine.arguments.dropFirst())

if !shouldLaunchNativeWindow(rawArgs) {
    execBackendDirectly(backendPath: backendPath, rawArgs: rawArgs)
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = SOCLensAppDelegate(backendPath: backendPath, desktopArgs: rawArgs)
app.delegate = delegate
app.run()
