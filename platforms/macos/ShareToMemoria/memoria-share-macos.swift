// Native macOS Share / Quick Action bridge for Memoria (#120).
// Kept strictly outside `crates/memoria-core` (#109).
//
// Build on macOS:
//   swiftc -O platforms/macos/ShareToMemoria/memoria-share-macos.swift -o memoria-share-macos
//
// Usage (invoked by macOS Quick Action / Automator / Share Extension):
//   memoria-share-macos --repo /path/to/private-memoria --url "https://github.com/org/repo" \
//     --note "Handles offline retries" --read-later --source-app Safari

import Foundation

struct ShareCliArgs {
    var repoPath: String = FileManager.default.currentDirectoryPath
    var memoriaBin: String = "memoria"
    var url: String?
    var title: String?
    var text: String?
    var filePath: String?
    var note: String?
    var readLater: Bool = false
    var sourceApp: String?
    var destinationId: String?
    var destinationLabel: String?
    var rememberDestination: Bool = false
}

func parseArgs() -> ShareCliArgs {
    var cfg = ShareCliArgs()
    let args = Array(CommandLine.arguments.dropFirst())
    var i = 0
    while i < args.count {
        let flag = args[i]
        func nextVal() -> String? {
            if i + 1 < args.count {
                i += 1
                return args[i]
            }
            return nil
        }
        switch flag {
        case "--repo": cfg.repoPath = nextVal() ?? cfg.repoPath
        case "--memoria-bin": cfg.memoriaBin = nextVal() ?? cfg.memoriaBin
        case "--url": cfg.url = nextVal()
        case "--title": cfg.title = nextVal()
        case "--text": cfg.text = nextVal()
        case "--file": cfg.filePath = nextVal()
        case "--note": cfg.note = nextVal()
        case "--read-later": cfg.readLater = true
        case "--source-app": cfg.sourceApp = nextVal()
        case "--destination-id": cfg.destinationId = nextVal()
        case "--destination-label": cfg.destinationLabel = nextVal()
        case "--remember-destination": cfg.rememberDestination = true
        default: break
        }
        i += 1
    }
    return cfg
}

func inferMimeType(for path: String) -> String {
    let ext = URL(fileURLWithPath: path).pathExtension.lowercased()
    switch ext {
    case "md", "markdown": return "text/markdown"
    case "txt": return "text/plain"
    case "html", "htm": return "text/html"
    case "pdf": return "application/pdf"
    case "json": return "application/json"
    case "csv": return "text/csv"
    default: return "application/octet-stream"
    }
}

func run() -> Int32 {
    let cfg = parseArgs()
    let now = Date()
    let iso = ISO8601DateFormatter()
    iso.formatOptions = [.withInternetDateTime]
    let capturedAt = iso.string(from: now)
    let capturedAtUnix = Int64(now.timeIntervalSince1970)

    var inputObj: [String: Any]
    if let filePath = cfg.filePath {
        let fileURL = URL(fileURLWithPath: filePath)
        guard let data = try? Data(contentsOf: fileURL) else {
            fputs("{\"error\":\"unable to read shared document\"}\n", stderr)
            return 1
        }
        let mime = inferMimeType(for: filePath)
        var doc: [String: Any] = [
            "kind": "document",
            "filename": fileURL.lastPathComponent,
            "mime_type": mime,
            "byte_len": data.count
        ]
        if mime.hasPrefix("text/") || mime == "application/json",
           let text = String(data: data, encoding: .utf8) {
            doc["content_text"] = text
        }
        if let u = cfg.url {
            doc["source_url"] = u
        }
        inputObj = doc
    } else if let text = cfg.text {
        var sel: [String: Any] = [
            "kind": "selected_text",
            "text": text
        ]
        if let u = cfg.url { sel["source_url"] = u }
        if let t = cfg.title { sel["title"] = t }
        inputObj = sel
    } else if let url = cfg.url {
        var uObj: [String: Any] = [
            "kind": "url",
            "url": url
        ]
        if let t = cfg.title { uObj["title"] = t }
        inputObj = uObj
    } else {
        fputs("{\"error\":\"provide --url, --text, or --file\"}\n", stderr)
        return 1
    }

    var provenance: [String: Any] = [
        "platform": "macos",
        "client_id": "macos-share-quick-action",
        "captured_at": capturedAt,
        "captured_at_unix": capturedAtUnix
    ]
    if let app = cfg.sourceApp {
        provenance["source_app"] = app
    }

    var payload: [String: Any] = [
        "input": inputObj,
        "remember_destination": cfg.rememberDestination,
        "read_later": cfg.readLater,
        "provenance": provenance
    ]
    if let note = cfg.note {
        payload["note"] = note
    }
    if let destId = cfg.destinationId {
        payload["destination"] = [
            "id": destId,
            "label": cfg.destinationLabel ?? destId,
            "is_private": true,
            "authorized": true
        ]
    }

    guard let jsonBytes = try? JSONSerialization.data(withJSONObject: payload, options: []) else {
        fputs("{\"error\":\"failed to serialize share envelope\"}\n", stderr)
        return 1
    }

    let proc = Process()
    if cfg.memoriaBin.contains("/") {
        proc.executableURL = URL(fileURLWithPath: cfg.memoriaBin)
        proc.arguments = ["share-enqueue"]
    } else {
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = [cfg.memoriaBin, "share-enqueue"]
    }
    proc.currentDirectoryURL = URL(fileURLWithPath: cfg.repoPath)

    let inPipe = Pipe()
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardInput = inPipe
    proc.standardOutput = outPipe
    proc.standardError = errPipe

    do {
        try proc.run()
    } catch {
        fputs("{\"error\":\"failed to launch memoria binary\"}\n", stderr)
        return 1
    }

    inPipe.fileHandleForWriting.write(jsonBytes)
    inPipe.fileHandleForWriting.closeFile()
    proc.waitUntilExit()

    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    if !outData.isEmpty {
        FileHandle.standardOutput.write(outData)
    }
    if !errData.isEmpty {
        FileHandle.standardError.write(errData)
    }
    return proc.terminationStatus
}

exit(run())
