import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
    }
    private var window: NSWindow!
    private let caseField = NSTextField(string: Host.current().localizedName ?? "case")
    private let outputField = NSTextField(string: NSString(string: "~/Desktop/MLRC-Output").expandingTildeInPath)
    private let profilePopup = NSPopUpButton()
    private let liveCommandsBox = NSButton(checkboxWithTitle: "Live commands", target: nil, action: nil)
    private let fileArtifactsBox = NSButton(checkboxWithTitle: "File artifacts", target: nil, action: nil)
    private let securityHintsBox = NSButton(checkboxWithTitle: "Security tool hints", target: nil, action: nil)
    private let unifiedLogsBox = NSButton(checkboxWithTitle: "Unified Logs", target: nil, action: nil)
    private let htmlBox = NSButton(checkboxWithTitle: "HTML report", target: nil, action: nil)
    private let zipBox = NSButton(checkboxWithTitle: "ZIP export", target: nil, action: nil)
    private let manifestBox = NSButton(checkboxWithTitle: "Generate chain-of-custody manifest", target: nil, action: nil)
    private let logHoursField = NSTextField(string: "4")
    private let timeoutField = NSTextField(string: "60")
    private let runButton = NSButton(title: "Run Collection", target: nil, action: nil)
    private let dryRunButton = NSButton(title: "Dry Run / Validate Setup", target: nil, action: nil)
    private let aboutButton = NSButton(title: "About", target: nil, action: nil)
    private let openReportButton = NSButton(title: "Open Report", target: nil, action: nil)
    private let revealButton = NSButton(title: "Reveal Output", target: nil, action: nil)
    private let progress = NSProgressIndicator()
    private let logView = NSTextView()
    private var lastCaseDirectory: String?
    private var lastReportPath: String?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        applyApplicationIcon()
        buildWindow()
        showFirstRunNotice()
        NSApp.activate(ignoringOtherApps: true)
    }

    private func applyApplicationIcon() {
        if let iconPath = Bundle.main.path(forResource: "MLRC-AppIcon-1024-transparent", ofType: "png"),
           let icon = NSImage(contentsOfFile: iconPath) {
            NSApp.applicationIconImage = icon
        } else if let iconPath = Bundle.main.path(forResource: "MLRC", ofType: "icns"),
                  let icon = NSImage(contentsOfFile: iconPath) {
            NSApp.applicationIconImage = icon
        }
    }

    private func buildWindow() {
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 820, height: 620),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "macOS Live Response Collector"
        window.center()

        liveCommandsBox.state = .on
        fileArtifactsBox.state = .on
        securityHintsBox.state = .on
        htmlBox.state = .on
        zipBox.state = .on
        manifestBox.state = .on
        profilePopup.addItems(withTitles: ["Standard Collection", "Quick Triage", "Full Collection"])
        profilePopup.target = self
        profilePopup.action = #selector(profileChanged)

        caseField.placeholderString = "Case ID"
        outputField.placeholderString = "Output folder"
        logHoursField.placeholderString = "Hours"
        timeoutField.placeholderString = "Seconds"

        let chooseButton = NSButton(title: "Choose...", target: self, action: #selector(chooseOutputFolder))
        runButton.target = self
        runButton.action = #selector(runCollection)
        dryRunButton.target = self
        dryRunButton.action = #selector(runDryRun)
        aboutButton.target = self
        aboutButton.action = #selector(showAbout)
        openReportButton.target = self
        openReportButton.action = #selector(openReport)
        revealButton.target = self
        revealButton.action = #selector(revealOutput)
        openReportButton.isEnabled = false
        revealButton.isEnabled = false

        progress.style = .spinning
        progress.isDisplayedWhenStopped = false

        logView.isEditable = false
        logView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        let scrollView = NSScrollView()
        scrollView.hasVerticalScroller = true
        scrollView.documentView = logView

        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 14
        root.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        root.translatesAutoresizingMaskIntoConstraints = false

        let title = NSTextField(labelWithString: "macOS Live Response Collector")
        title.font = NSFont.boldSystemFont(ofSize: 22)

        let caseRow = row(label: "Case ID", views: [caseField])
        let outputRow = row(label: "Output", views: [outputField, chooseButton])
        let profileRow = row(label: "Profile", views: [profilePopup])
        let moduleRow = row(label: "Modules", views: [liveCommandsBox, fileArtifactsBox, securityHintsBox])
        let exportRow = row(label: "Export", views: [htmlBox, zipBox])
        let integrityRow = row(label: "Integrity", views: [manifestBox])
        let logsRow = row(label: "Logs", views: [unifiedLogsBox, NSTextField(labelWithString: "Hours"), logHoursField])
        let timeoutRow = row(label: "Timeout", views: [timeoutField, NSTextField(labelWithString: "seconds per command")])
        let actionRow = NSStackView(views: [runButton, dryRunButton, progress, openReportButton, revealButton, aboutButton])
        actionRow.orientation = .horizontal
        actionRow.spacing = 10

        [title, caseRow, outputRow, profileRow, moduleRow, exportRow, integrityRow, logsRow, timeoutRow, actionRow, scrollView].forEach(root.addArrangedSubview)

        window.contentView = NSView()
        window.contentView?.addSubview(root)
        NSLayoutConstraint.activate([
            root.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor),
            root.trailingAnchor.constraint(equalTo: window.contentView!.trailingAnchor),
            root.topAnchor.constraint(equalTo: window.contentView!.topAnchor),
            root.bottomAnchor.constraint(equalTo: window.contentView!.bottomAnchor),
            caseField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360),
            outputField.widthAnchor.constraint(greaterThanOrEqualToConstant: 470),
            logHoursField.widthAnchor.constraint(equalToConstant: 60),
            timeoutField.widthAnchor.constraint(equalToConstant: 80),
            scrollView.widthAnchor.constraint(equalTo: root.widthAnchor, constant: -40),
            scrollView.heightAnchor.constraint(greaterThanOrEqualToConstant: 260)
        ])

        appendLog("Ready.")
        window.makeKeyAndOrderFront(nil)
    }

    private func showFirstRunNotice() {
        let alert = NSAlert()
        alert.messageText = "Before You Collect"
        alert.informativeText = "MLRC collects live-response artifacts from this Mac and writes them to a timestamped evidence folder. For best results, grant Full Disk Access or run the CLI with sudo when appropriate. MLRC does not bypass macOS privacy controls and does not collect passwords, browser saved credentials, private keys, or tokens."
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    private func row(label: String, views: [NSView]) -> NSStackView {
        let title = NSTextField(labelWithString: label)
        title.font = NSFont.systemFont(ofSize: 13, weight: .semibold)
        title.alignment = .right
        title.widthAnchor.constraint(equalToConstant: 90).isActive = true

        let stack = NSStackView(views: [title] + views)
        stack.orientation = .horizontal
        stack.alignment = .centerY
        stack.spacing = 10
        return stack
    }

    @objc private func chooseOutputFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            outputField.stringValue = url.path
        }
    }

    @objc private func profileChanged() {
        switch profilePopup.titleOfSelectedItem ?? "Standard Collection" {
        case "Quick Triage":
            liveCommandsBox.state = .on
            fileArtifactsBox.state = .on
            securityHintsBox.state = .off
            unifiedLogsBox.state = .off
        case "Full Collection":
            liveCommandsBox.state = .on
            fileArtifactsBox.state = .on
            securityHintsBox.state = .on
            unifiedLogsBox.state = .on
        default:
            liveCommandsBox.state = .on
            fileArtifactsBox.state = .on
            securityHintsBox.state = .on
            unifiedLogsBox.state = .off
        }
    }

    @objc private func runDryRun() {
        runCollector(dryRun: true)
    }

    @objc private func runCollection() {
        runCollector(dryRun: false)
    }

    private func runCollector(dryRun: Bool) {
        runButton.isEnabled = false
        dryRunButton.isEnabled = false
        openReportButton.isEnabled = false
        revealButton.isEnabled = false
        progress.startAnimation(nil)
        logView.string = ""
        lastCaseDirectory = nil
        lastReportPath = nil

        let collector = Bundle.main.path(forResource: "mlrc", ofType: "py")
            ?? FileManager.default.currentDirectoryPath + "/mlrc.py"

        var args = [
            "python3",
            collector,
            "--case-id", caseField.stringValue.isEmpty ? "case" : caseField.stringValue,
            "--output", outputField.stringValue,
            "--profile", cliProfile(),
            "--command-timeout", timeoutField.stringValue.isEmpty ? "60" : timeoutField.stringValue
        ]

        if dryRun { args.append("--dry-run") }
        if zipBox.state == .on { args.append("--zip") }
        if htmlBox.state != .on { args.append("--no-html") }
        if unifiedLogsBox.state == .on {
            args.append(contentsOf: ["--include-logs", "--log-hours", logHoursField.stringValue.isEmpty ? "4" : logHoursField.stringValue])
        }
        if liveCommandsBox.state != .on { args.append("--skip-commands") }
        if fileArtifactsBox.state != .on { args.append("--skip-files") }
        if securityHintsBox.state != .on { args.append("--skip-security-hints") }
        if manifestBox.state != .on { args.append("--no-manifest") }

        appendLog("$ /usr/bin/env " + args.map(shellQuote).joined(separator: " "))
        if manifestBox.state == .on && !dryRun {
            appendLog("Building chain-of-custody manifest...")
            appendLog("Hashing evidence files...")
            appendLog("Finalizing evidence package...")
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = args

            let output = Pipe()
            process.standardOutput = output
            process.standardError = output

            do {
                try process.run()
                process.waitUntilExit()
                let data = output.fileHandleForReading.readDataToEndOfFile()
                let text = String(data: data, encoding: .utf8) ?? ""
                DispatchQueue.main.async {
                    self.handleCompletion(exitCode: process.terminationStatus, output: text, dryRun: dryRun)
                }
            } catch {
                DispatchQueue.main.async {
                    self.handleCompletion(exitCode: -1, output: error.localizedDescription, dryRun: dryRun)
                }
            }
        }
    }

    private func handleCompletion(exitCode: Int32, output: String, dryRun: Bool) {
        appendLog(output)
        lastCaseDirectory = value(after: "Case directory: ", in: output)
        lastReportPath = value(after: "HTML report: ", in: output)
        progress.stopAnimation(nil)
        runButton.isEnabled = true
        dryRunButton.isEnabled = true
        openReportButton.isEnabled = lastReportPath != nil
        revealButton.isEnabled = lastCaseDirectory != nil
        if dryRun {
            appendLog(exitCode == 0 ? "Dry run passed." : "Dry run failed with exit code \(exitCode).")
        } else if exitCode == 0 && output.contains("[WARN]") {
            appendLog("Completed with warnings.")
        } else {
            appendLog(exitCode == 0 ? "Collection complete." : "Collection failed with exit code \(exitCode).")
        }
    }

    private func cliProfile() -> String {
        switch profilePopup.titleOfSelectedItem ?? "Standard Collection" {
        case "Quick Triage": return "quick"
        case "Full Collection": return "full"
        default: return "standard"
        }
    }

    @objc private func showAbout() {
        let alert = NSAlert()
        alert.messageText = "macOS Live Response Collector\nMLRC"
        alert.informativeText = "Version \(appVersion)\n\nSimple live-response collection for macOS incident response.\n\nCopyright © 2026 Liquidsky Security. All rights reserved.\n\nMLRC is intended for authorized incident response, forensic triage, and defensive security work only."
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    @objc private func openReport() {
        guard let path = lastReportPath else { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: path))
    }

    @objc private func revealOutput() {
        guard let path = lastCaseDirectory else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    private func appendLog(_ text: String) {
        let current = logView.string
        logView.string = current.isEmpty ? text : current + "\n" + text
        logView.scrollToEndOfDocument(nil)
    }

    private func value(after prefix: String, in text: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) {
            if line.hasPrefix(prefix) {
                return String(line.dropFirst(prefix.count))
            }
        }
        return nil
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
