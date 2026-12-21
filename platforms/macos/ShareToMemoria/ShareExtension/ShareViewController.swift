// Native macOS Share Extension (com.apple.share-services) template for Memoria (#120).
// Kept strictly outside `crates/memoria-core` (#109).
//
// Shows the target destination (defaulting to Private Memoria), optional note,
// and read-later flag, then delegates durable local enqueue to `memoria-share-macos`.

#if os(macOS)
import Cocoa
import UniformTypeIdentifiers

final class ShareViewController: NSViewController {
    private let destinationLabel = NSTextField(labelWithString: "Destination: Private Memoria (Local)")
    private let noteField = NSTextField(string: "")
    private let readLaterCheckbox = NSButton(checkboxWithTitle: "Save to Reading List (Read Later)", target: nil, action: nil)
    private let statusLabel = NSTextField(labelWithString: "Ready")

    override func loadView() {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 180))
        destinationLabel.frame = NSRect(x: 16, y: 140, width: 348, height: 22)
        noteField.placeholderString = "Why does this matter? (optional)"
        noteField.frame = NSRect(x: 16, y: 102, width: 348, height: 26)
        readLaterCheckbox.frame = NSRect(x: 16, y: 70, width: 348, height: 22)
        readLaterCheckbox.state = .on
        statusLabel.frame = NSRect(x: 16, y: 42, width: 348, height: 20)

        let saveBtn = NSButton(title: "Save to Memoria", target: self, action: #selector(onSave))
        saveBtn.frame = NSRect(x: 230, y: 10, width: 134, height: 28)
        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancelBtn.frame = NSRect(x: 140, y: 10, width: 80, height: 28)

        root.addSubview(destinationLabel)
        root.addSubview(noteField)
        root.addSubview(readLaterCheckbox)
        root.addSubview(statusLabel)
        root.addSubview(saveBtn)
        root.addSubview(cancelBtn)
        self.view = root
    }

    @objc private func onSave() {
        guard let item = extensionContext?.inputItems.first as? NSExtensionItem,
              let provider = item.attachments?.first else {
            statusLabel.stringValue = "No supported share input found."
            return
        }
        statusLabel.stringValue = "Enqueueing durably..."
        if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            provider.loadItem(forTypeIdentifier: UTType.url.identifier, options: nil) { [weak self] data, _ in
                guard let self = self, let url = data as? URL else { return }
                self.dispatchToBridge(args: ["--url", url.absoluteString])
            }
        } else if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            provider.loadItem(forTypeIdentifier: UTType.plainText.identifier, options: nil) { [weak self] data, _ in
                guard let self = self, let text = data as? String else { return }
                self.dispatchToBridge(args: ["--text", text])
            }
        } else {
            statusLabel.stringValue = "Unsupported input type."
        }
    }

    private func dispatchToBridge(args: [String]) {
        DispatchQueue.main.async {
            var fullArgs = args
            let note = self.noteField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !note.isEmpty {
                fullArgs += ["--note", note]
            }
            if self.readLaterCheckbox.state == .on {
                fullArgs.append("--read-later")
            }
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/local/bin/memoria-share-macos")
            proc.arguments = fullArgs
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus == 0 {
                    self.extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
                } else {
                    self.statusLabel.stringValue = "Retryable failure: check Memoria destination authorization."
                }
            } catch {
                self.statusLabel.stringValue = "Install memoria-share-macos helper first."
            }
        }
    }

    @objc private func onCancel() {
        extensionContext?.cancelRequest(withError: NSError(domain: "ai.decapodlabs.memoria.share", code: 0))
    }
}
#endif
