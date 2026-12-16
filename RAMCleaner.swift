import SwiftUI
import AppKit
import Darwin

// MARK: - Mémoire système

struct MemStats {
    var total: UInt64 = ProcessInfo.processInfo.physicalMemory
    var app: UInt64 = 0
    var wired: UInt64 = 0
    var compressed: UInt64 = 0
    var cached: UInt64 = 0
    var swapUsed: UInt64 = 0
    var pressure: Int32 = 1

    var used: UInt64 { app + wired + compressed }
    var usedFraction: Double { min(1, Double(used) / Double(max(total, 1))) }
}

func readMemStats() -> MemStats {
    var s = MemStats()

    var info = vm_statistics64()
    var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64>.size / MemoryLayout<integer_t>.size)
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &count)
        }
    }
    if kr == KERN_SUCCESS {
        // Même découpage que le Moniteur d'activité.
        let page = UInt64(vm_kernel_page_size)
        let internalPages = UInt64(info.internal_page_count)
        let purgeable = UInt64(info.purgeable_count)
        s.app = (internalPages > purgeable ? internalPages - purgeable : 0) * page
        s.wired = UInt64(info.wire_count) * page
        s.compressed = UInt64(info.compressor_page_count) * page
        s.cached = (UInt64(info.external_page_count) + purgeable) * page
    }

    var swap = xsw_usage()
    var swapSize = MemoryLayout<xsw_usage>.size
    if sysctlbyname("vm.swapusage", &swap, &swapSize, nil, 0) == 0 {
        s.swapUsed = swap.xsu_used
    }

    var level: Int32 = 1
    var levelSize = MemoryLayout<Int32>.size
    if sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &levelSize, nil, 0) == 0 {
        s.pressure = level
    }
    return s
}

// MARK: - Processus

struct ProcGroup: Identifiable {
    let id: String
    var name: String
    var detail: String = ""
    var bytes: UInt64 = 0
    var pids: [pid_t] = []
    var icon: NSImage?
    var app: NSRunningApplication?
    var canQuit = true
}

private var iconCache: [String: NSImage] = [:]

private func allPids() -> [pid_t] {
    let n = proc_listallpids(nil, 0)
    guard n > 0 else { return [] }
    var pids = [pid_t](repeating: 0, count: Int(n) + 128)
    let got = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
    return pids.prefix(Int(max(got, 0))).filter { $0 > 0 }
}

private func footprint(_ pid: pid_t) -> UInt64? {
    var ri = rusage_info_v4()
    let r = withUnsafeMutablePointer(to: &ri) {
        $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
            proc_pid_rusage(pid, RUSAGE_INFO_V4, $0)
        }
    }
    return r == 0 ? ri.ri_phys_footprint : nil
}

private func execPath(_ pid: pid_t) -> String? {
    var buf = [CChar](repeating: 0, count: 4096)
    return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
}

private func bsdInfo(_ pid: pid_t) -> proc_bsdinfo? {
    var bsd = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size ? bsd : nil
}

func formatAge(since start: UInt64) -> String {
    let secs = max(0, Int(Date().timeIntervalSince1970) - Int(start))
    if secs >= 86_400 { return "\(secs / 86_400) j" }
    if secs >= 3_600 { return "\(secs / 3_600) h" }
    return "\(max(1, secs / 60)) min"
}

/// Processus de l'utilisateur, regroupés par application, triés par mémoire.
func topProcesses(limit: Int) -> [ProcGroup] {
    let me = getpid()
    let uid = getuid()
    var appByPath: [String: NSRunningApplication] = [:]
    for a in NSWorkspace.shared.runningApplications where a.activationPolicy == .regular {
        if let p = a.bundleURL?.path { appByPath[p] = a }
    }

    var groups: [String: ProcGroup] = [:]
    for pid in allPids() where pid != me {
        guard let bsd = bsdInfo(pid), bsd.pbi_uid == uid,
              let bytes = footprint(pid), bytes > 0,
              let path = execPath(pid) else { continue }
        let exe = (path as NSString).lastPathComponent
        if exe == "loginwindow" { continue }

        let key: String
        var g: ProcGroup

        if path.contains("/claude/versions/"), exe.first?.isNumber == true {
            // Claude Code en terminal : le binaire porte le numéro de version.
            key = "pid:\(pid)"
            g = ProcGroup(id: key, name: "Claude Code \(exe)")
            g.detail = "terminal · ouverte depuis \(formatAge(since: bsd.pbi_start_tvsec))"
        } else if let r = path.range(of: ".app/") {
            let bundle = String(path[..<r.upperBound].dropLast())
            key = bundle
            if let existing = groups[key] {
                g = existing
            } else {
                var name = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
                if bundle.contains("/Claude/claude-code") { name = "Claude Code (app Claude)" }
                g = ProcGroup(id: key, name: name)
                g.app = appByPath[bundle]
                if iconCache[bundle] == nil { iconCache[bundle] = NSWorkspace.shared.icon(forFile: bundle) }
                g.icon = iconCache[bundle]
            }
        } else {
            key = "pid:\(pid)"
            g = ProcGroup(id: key, name: exe)
        }

        if path.hasPrefix("/System/") || path.hasPrefix("/usr/libexec/") || path.hasPrefix("/usr/sbin/") {
            g.canQuit = false
        }
        g.bytes += bytes
        g.pids.append(pid)
        groups[key] = g
    }

    return groups.values
        .sorted { $0.bytes > $1.bytes }
        .prefix(limit)
        .map { g in
            var g = g
            if g.detail.isEmpty, g.pids.count > 1 { g.detail = "\(g.pids.count) processus" }
            return g
        }
}

// MARK: - Format

func fmt(_ bytes: UInt64) -> String {
    let gb = Double(bytes) / 1_073_741_824
    let s = gb >= 0.9995 / 1.024 // dès 1000 Mo, on passe en Go
        ? String(format: "%.1f Go", gb)
        : String(format: "%.0f Mo", Double(bytes) / 1_048_576)
    return s.replacingOccurrences(of: ".", with: ",")
}

// MARK: - Modèle

@MainActor
final class Model: ObservableObject {
    @Published var mem = readMemStats()
    @Published var procs: [ProcGroup] = []
    @Published var purging = false
    @Published var message: String?
    private var timer: Timer?

    func start() {
        guard timer == nil else { return }
        refresh()
        let t = Timer(timeInterval: 3, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    func refresh() {
        mem = readMemStats()
        procs = topProcesses(limit: 10)
    }

    func quit(_ g: ProcGroup) {
        if let app = g.app {
            app.terminate() // fermeture propre : l'app peut proposer d'enregistrer
        } else {
            for pid in g.pids { kill(pid, SIGTERM) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in self?.refresh() }
    }

    func purge() {
        guard !purging else { return }
        purging = true
        message = nil
        let before = readMemStats()
        Task.detached {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", """
                do shell script "/usr/sbin/purge" with prompt "RAM Cleaner veut purger le cache mémoire." with administrator privileges
                """]
            p.standardOutput = Pipe()
            p.standardError = Pipe()
            var ok = false
            do { try p.run(); p.waitUntilExit(); ok = p.terminationStatus == 0 } catch {}
            let succeeded = ok
            await MainActor.run {
                self.purging = false
                self.refresh()
                if succeeded {
                    let freed = before.cached > self.mem.cached ? before.cached - self.mem.cached : 0
                    self.message = "Cache libéré : \(fmt(freed))"
                } else {
                    self.message = "Purge annulée"
                }
            }
        }
    }
}

// MARK: - Interface

private let panelWidth: CGFloat = 340

struct MemoryBar: View {
    let mem: MemStats
    var body: some View {
        let parts: [(UInt64, Color)] = [
            (mem.app, .blue), (mem.wired, .orange), (mem.compressed, .purple), (mem.cached, .gray.opacity(0.45)),
        ]
        HStack(spacing: 1) {
            ForEach(Array(parts.enumerated()), id: \.offset) { _, part in
                Rectangle()
                    .fill(part.1)
                    .frame(width: max(0, panelWidth * CGFloat(Double(part.0) / Double(max(mem.total, 1))) - 1))
            }
            Spacer(minLength: 0)
        }
        .frame(width: panelWidth, height: 10)
        .background(Color.primary.opacity(0.08))
        .clipShape(Capsule())
    }
}

struct LegendItem: View {
    let color: Color
    let label: String
    let value: UInt64
    var body: some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label).foregroundStyle(.secondary)
            Spacer(minLength: 2)
            Text(fmt(value)).monospacedDigit()
        }
        .font(.system(size: 11))
    }
}

struct ProcRow: View {
    let g: ProcGroup
    let onQuit: () -> Void
    @State private var confirming = false

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if let icon = g.icon {
                    Image(nsImage: icon).resizable()
                } else {
                    Image(systemName: "terminal")
                        .resizable().scaledToFit().padding(4)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 22, height: 22)

            VStack(alignment: .leading, spacing: 1) {
                Text(g.name).font(.system(size: 12, weight: .medium)).lineLimit(1)
                if !g.detail.isEmpty {
                    Text(g.detail).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 4)
            Text(fmt(g.bytes)).font(.system(size: 12)).monospacedDigit().foregroundStyle(.secondary)

            Button {
                if confirming {
                    confirming = false
                    onQuit()
                } else {
                    confirming = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 3) { confirming = false }
                }
            } label: {
                Text(confirming ? "Sûr ?" : "Quitter")
                    .font(.system(size: 11))
                    .foregroundStyle(confirming ? Color.red : Color.primary)
                    .frame(width: 46)
            }
            .controlSize(.small)
            .opacity(g.canQuit ? 1 : 0)
            .disabled(!g.canQuit)
        }
        .frame(height: 30)
    }
}

struct ContentView: View {
    @ObservedObject var model: Model

    private var pressure: (String, Color) {
        switch model.mem.pressure {
        case 4: return ("Pression critique", .red)
        case 2: return ("Pression élevée", .orange)
        default: return ("Pression normale", .green)
        }
    }

    var body: some View {
        let mem = model.mem
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(fmt(mem.used)).font(.system(size: 26, weight: .semibold)).monospacedDigit()
                Text("sur \(fmt(mem.total))").font(.system(size: 13)).foregroundStyle(.secondary)
                Spacer()
                HStack(spacing: 5) {
                    Circle().fill(pressure.1).frame(width: 8, height: 8)
                    Text(pressure.0).font(.system(size: 11))
                }
            }

            MemoryBar(mem: mem)

            Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 5) {
                GridRow {
                    LegendItem(color: .blue, label: "Apps", value: mem.app)
                    LegendItem(color: .orange, label: "Système", value: mem.wired)
                }
                GridRow {
                    LegendItem(color: .purple, label: "Compressée", value: mem.compressed)
                    LegendItem(color: .gray.opacity(0.6), label: "Cache", value: mem.cached)
                }
                GridRow {
                    LegendItem(color: .clear, label: "Swap utilisé", value: mem.swapUsed)
                    Color.clear.frame(height: 1)
                }
            }

            Divider()

            Text("CE QUI CONSOMME LE PLUS")
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(.secondary)

            VStack(spacing: 2) {
                ForEach(model.procs) { g in
                    ProcRow(g: g) { model.quit(g) }
                }
            }

            Divider()

            HStack(spacing: 8) {
                Button {
                    model.purge()
                } label: {
                    Label(model.purging ? "Purge en cours…" : "Purger le cache", systemImage: "sparkles")
                }
                .disabled(model.purging)

                if let message = model.message {
                    Text(message).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                Button("Fermer l'app") { NSApp.terminate(nil) }
                    .buttonStyle(.plain)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(width: panelWidth + 28)
        .onAppear { model.start() }
    }
}

// MARK: - Logo (une barrette de RAM qui brille)

/// Étoile à quatre branches.
struct Sparkle: Shape {
    func path(in r: CGRect) -> Path {
        let c = CGPoint(x: r.midX, y: r.midY)
        let tips = [
            CGPoint(x: r.midX, y: r.minY), CGPoint(x: r.maxX, y: r.midY),
            CGPoint(x: r.midX, y: r.maxY), CGPoint(x: r.minX, y: r.midY),
        ]
        var p = Path()
        p.move(to: tips[0])
        for i in 1...4 {
            let a = tips[(i - 1) % 4], b = tips[i % 4]
            let mid = CGPoint(x: (a.x + b.x) / 2, y: (a.y + b.y) / 2)
            p.addQuadCurve(to: b, control: CGPoint(x: c.x + (mid.x - c.x) * 0.16, y: c.y + (mid.y - c.y) * 0.16))
        }
        p.closeSubpath()
        return p
    }
}

struct RamStick: View {
    var body: some View {
        ZStack(alignment: .top) {
            // Contacts dorés, avec le détrompeur
            HStack(spacing: 10) {
                ForEach(0..<15, id: \.self) { i in
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(LinearGradient(
                            colors: [Color(red: 1, green: 0.84, blue: 0.35), Color(red: 0.96, green: 0.62, blue: 0.1)],
                            startPoint: .top, endPoint: .bottom))
                        .frame(width: 24, height: 64)
                        .opacity(i == 9 ? 0 : 1)
                }
            }
            .offset(y: 200)

            RoundedRectangle(cornerRadius: 32, style: .continuous)
                .fill(LinearGradient(
                    colors: [.white, Color(red: 0.86, green: 0.9, blue: 1)],
                    startPoint: .top, endPoint: .bottom))
                .frame(width: 580, height: 230)

            HStack(spacing: 30) {
                ForEach(0..<4, id: \.self) { _ in
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(LinearGradient(
                            colors: [Color(red: 0.24, green: 0.22, blue: 0.62), Color(red: 0.14, green: 0.12, blue: 0.42)],
                            startPoint: .top, endPoint: .bottom))
                        .frame(width: 100, height: 122)
                }
            }
            .offset(y: 46)
        }
        .frame(width: 580, height: 270, alignment: .top)
    }
}

struct IconView: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 185, style: .continuous)
                .fill(LinearGradient(
                    colors: [Color(red: 0.2, green: 0.62, blue: 1), Color(red: 0.4, green: 0.2, blue: 0.88)],
                    startPoint: .topLeading, endPoint: .bottomTrailing))
            // Reflet doux en haut
            RoundedRectangle(cornerRadius: 185, style: .continuous)
                .fill(LinearGradient(colors: [.white.opacity(0.22), .clear], startPoint: .top, endPoint: .center))

            RamStick()
                .rotationEffect(.degrees(-16))
                .shadow(color: Color(red: 0.1, green: 0.05, blue: 0.35).opacity(0.45), radius: 28, y: 22)
                .offset(x: -22, y: 78)

            Sparkle().fill(.white)
                .frame(width: 210, height: 210).offset(x: 222, y: -252)
            Sparkle().fill(.white.opacity(0.9))
                .frame(width: 96, height: 96).offset(x: 62, y: -292)
            Sparkle().fill(.white.opacity(0.8))
                .frame(width: 64, height: 64).offset(x: -300, y: -130)
        }
        .frame(width: 824, height: 824)
        .frame(width: 1024, height: 1024)
    }
}

@MainActor
func writePNG<V: View>(_ view: V, scale: CGFloat, to path: String) {
    let renderer = ImageRenderer(content: view)
    renderer.scale = scale
    if let img = renderer.nsImage, let tiff = img.tiffRepresentation,
       let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) {
        try? png.write(to: URL(fileURLWithPath: path))
    }
}

struct RAMCleanerApp: App {
    @StateObject private var model = Model()

    var body: some Scene {
        Window("RAM Cleaner", id: "main") {
            ContentView(model: model)
        }
        .windowResizability(.contentSize)
        .windowLevel(.floating) // reste au-dessus des fenêtres en mosaïque (yabai)

        MenuBarExtra {
            ContentView(model: model)
        } label: {
            HStack(spacing: 3) {
                Image(systemName: "memorychip")
                Text("\(Int((model.mem.usedFraction * 100).rounded())) %")
            }
            .onAppear { model.start() }
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - Entrée

@main
enum Main {
    @MainActor
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--dump") {
            let m = readMemStats()
            print("Utilisée \(fmt(m.used)) / \(fmt(m.total))  apps=\(fmt(m.app)) système=\(fmt(m.wired)) compressée=\(fmt(m.compressed)) cache=\(fmt(m.cached)) swap=\(fmt(m.swapUsed)) pression=\(m.pressure)")
            for g in topProcesses(limit: 15) {
                print("\(fmt(g.bytes))\t\(g.name)\t\(g.detail)\t\(g.canQuit ? "" : "[système]")")
            }
            return
        }
        if let i = args.firstIndex(of: "--snapshot"), i + 1 < args.count {
            let model = Model()
            model.refresh()
            writePNG(ContentView(model: model)
                .background(Color(nsColor: .windowBackgroundColor))
                .environment(\.colorScheme, .dark), scale: 2, to: args[i + 1])
            return
        }
        if let i = args.firstIndex(of: "--icon"), i + 1 < args.count {
            writePNG(IconView(), scale: 1, to: args[i + 1])
            return
        }
        RAMCleanerApp.main()
    }
}
