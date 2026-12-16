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
    /// Appartient à un autre utilisateur (root, _windowserver…) : visible, mais pas à nous de le quitter.
    var isSystem = false
}

private var iconCache: [String: NSImage] = [:]

private func footprint(_ pid: pid_t) -> UInt64? {
    var ri = rusage_info_v4()
    let r = withUnsafeMutablePointer(to: &ri) {
        $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
            proc_pid_rusage(pid, RUSAGE_INFO_V4, $0)
        }
    }
    return r == 0 ? ri.ri_phys_footprint : nil
}

/// Ce que `ps` sait de chaque processus. C'est le seul moyen de voir ceux des autres
/// utilisateurs (root, WindowServer…) sans droits administrateur.
private struct PsEntry {
    let pid: pid_t
    let uid: uid_t
    let resident: UInt64
    let path: String
}

private func psEntries() -> [PsEntry] {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/ps")
    p.arguments = ["-axo", "pid=,uid=,rss=,comm="]
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return [] }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return String(decoding: data, as: UTF8.self).split(separator: "\n").compactMap { line in
        // Le chemin vient en dernier et peut contenir des espaces.
        let fields = line.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true)
        guard fields.count == 4, let pid = pid_t(fields[0]), let uid = uid_t(fields[1]),
              let kb = UInt64(fields[2]) else { return nil }
        return PsEntry(pid: pid, uid: uid, resident: kb * 1024, path: String(fields[3]))
    }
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
/// Tous les processus de la machine, regroupés par application, du plus gourmand au plus léger.
func allProcesses() -> [ProcGroup] {
    let me = getpid()
    let uid = getuid()
    var appByPid: [pid_t: NSRunningApplication] = [:]
    var appByPath: [String: NSRunningApplication] = [:]
    for a in NSWorkspace.shared.runningApplications {
        appByPid[a.processIdentifier] = a
        if a.activationPolicy == .regular, let p = a.bundleURL?.path { appByPath[p] = a }
    }

    var groups: [String: ProcGroup] = [:]
    for entry in psEntries() where entry.pid != me && entry.pid != 0 {
        let pid = entry.pid
        let mine = entry.uid == uid
        // L'empreinte mémoire et le chemin exact ne sont lisibles que pour nos propres processus.
        let path = (mine ? execPath(pid) : nil) ?? entry.path
        let bytes = (mine ? footprint(pid) : nil) ?? entry.resident
        guard bytes > 0 else { continue }
        let exe = (path as NSString).lastPathComponent
        if exe == "loginwindow" { continue }

        // Le chemin du binaire peut mentir (les navigateurs Chromium tournent depuis une
        // copie temporaire) : on fait d'abord confiance à ce que macOS sait de l'app.
        var bundle: String?
        if let p = appByPid[pid]?.bundleURL?.path, p.hasSuffix(".app") {
            bundle = p
        } else if let r = path.range(of: ".app/") {
            bundle = String(path[..<r.upperBound].dropLast())
        }

        let key: String
        var g: ProcGroup

        if mine, path.contains("/claude/versions/"), exe.first?.isNumber == true {
            // Claude Code en terminal : le binaire porte le numéro de version.
            key = "pid:\(pid)"
            g = ProcGroup(id: key, name: "Claude Code \(exe)")
            if let bsd = bsdInfo(pid) {
                g.detail = "terminal · ouverte depuis \(formatAge(since: bsd.pbi_start_tvsec))"
            }
        } else if let bundle {
            key = (mine ? "" : "sys:") + bundle
            if let existing = groups[key] {
                g = existing
            } else {
                var name = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
                if bundle.contains("/Claude/claude-code") { name = "Claude Code (app Claude)" }
                g = ProcGroup(id: key, name: name)
                if mine { g.app = appByPath[bundle] }
                if iconCache[bundle] == nil { iconCache[bundle] = NSWorkspace.shared.icon(forFile: bundle) }
                g.icon = iconCache[bundle]
            }
        } else if mine {
            key = "pid:\(pid)"
            g = ProcGroup(id: key, name: exe)
        } else {
            key = "sys:\(exe)"
            g = groups[key] ?? ProcGroup(id: key, name: exe)
        }

        if !mine {
            g.isSystem = true
            g.canQuit = false
        } else if path.hasPrefix("/System/") || path.hasPrefix("/usr/libexec/") || path.hasPrefix("/usr/sbin/") {
            g.canQuit = false
        }
        g.bytes += bytes
        g.pids.append(pid)
        groups[key] = g
    }

    return groups.values
        .sorted { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.id < $1.id }
        .map { g in
            var g = g
            if g.detail.isEmpty {
                var parts: [String] = []
                if g.isSystem { parts.append("service système") }
                if g.pids.count > 1 { parts.append("\(g.pids.count) processus") }
                g.detail = parts.joined(separator: " · ")
            }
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
    @Published var showAll = false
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
        procs = allProcesses()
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
                // Le cache se remplit à nouveau tout seul : le chiffre ne reste pas vrai longtemps.
                let shown = self.message
                DispatchQueue.main.asyncAfter(deadline: .now() + 10) {
                    if self.message == shown { self.message = nil }
                }
            }
        }
    }
}

// MARK: - Interface

private let panelWidth: CGFloat = 340
private let rowHeight: CGFloat = 30
private let rowSpacing: CGFloat = 2
private let shortListCount = 10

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
        .frame(height: rowHeight)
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

    private var listHeight: CGFloat {
        CGFloat(shortListCount) * rowHeight + CGFloat(shortListCount - 1) * rowSpacing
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

            HStack {
                Text("CE QUI CONSOMME LE PLUS")
                    .font(.system(size: 10, weight: .semibold))
                Spacer()
                Text("\(model.procs.reduce(0) { $0 + $1.pids.count }) processus")
                    .font(.system(size: 10))
                    .monospacedDigit()
            }
            .foregroundStyle(.secondary)

            if model.showAll {
                ScrollView {
                    LazyVStack(spacing: rowSpacing) {
                        ForEach(model.procs) { g in
                            ProcRow(g: g) { model.quit(g) }
                        }
                    }
                }
                .frame(height: listHeight)
            } else {
                VStack(spacing: rowSpacing) {
                    ForEach(model.procs.prefix(shortListCount)) { g in
                        ProcRow(g: g) { model.quit(g) }
                    }
                }
            }

            // Le haut de la liste ne montre qu'une partie de la mémoire : le reste est ici.
            let rest = model.procs.dropFirst(shortListCount)
            if !rest.isEmpty {
                Button {
                    model.showAll.toggle()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: model.showAll ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9, weight: .semibold))
                        Text(model.showAll
                             ? "Réduire la liste"
                             : "\(rest.count) autres · \(fmt(rest.reduce(0) { $0 + $1.bytes }))")
                            .monospacedDigit()
                        Spacer()
                        if !model.showAll { Text("Tout afficher") }
                    }
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Divider()

            HStack(spacing: 8) {
                Button {
                    model.purge()
                } label: {
                    Label(model.purging ? "Purge en cours…" : "Purger le cache", systemImage: "sparkles")
                }
                .disabled(model.purging)
                .fixedSize()

                if let message = model.message {
                    Text(message).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer(minLength: 0)
                Button("Fermer l'app") { NSApp.terminate(nil) }
                    .buttonStyle(.plain)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .fixedSize()
            }
        }
        .padding(14)
        .frame(width: panelWidth + 28)
        .onAppear { model.start() }
    }
}

// MARK: - Logo (jauge mémoire autour d'une puce)

/// Puce vue de dessus, avec trois broches par côté.
struct Chip: View {
    var size: CGFloat
    var tint: Color
    var core: Color

    var body: some View {
        let pinWidth = size * 0.115, pinLength = size * 0.17, step = size * 0.27
        ZStack {
            VStack(spacing: step - pinWidth) {
                ForEach(0..<3, id: \.self) { _ in
                    Capsule().fill(tint).frame(width: size + 2 * pinLength, height: pinWidth)
                }
            }
            HStack(spacing: step - pinWidth) {
                ForEach(0..<3, id: \.self) { _ in
                    Capsule().fill(tint).frame(width: pinWidth, height: size + 2 * pinLength)
                }
            }
            RoundedRectangle(cornerRadius: size * 0.21, style: .continuous)
                .fill(tint).frame(width: size, height: size)
            RoundedRectangle(cornerRadius: size * 0.1, style: .continuous)
                .fill(core).frame(width: size * 0.46, height: size * 0.46)
        }
    }
}

struct IconView: View {
    var body: some View {
        let mint = Color(red: 0.30, green: 0.92, blue: 0.66)
        let mintDeep = Color(red: 0.10, green: 0.72, blue: 0.56)
        let ink = Color(red: 0.09, green: 0.09, blue: 0.11)
        let diameter: CGFloat = 480, thickness: CGFloat = 86, fill = 0.70

        ZStack {
            RoundedRectangle(cornerRadius: 185, style: .continuous)
                .fill(LinearGradient(colors: [Color(white: 0.2), Color(white: 0.07)], startPoint: .top, endPoint: .bottom))

            Circle()
                .stroke(Color.white.opacity(0.10), lineWidth: thickness)
                .frame(width: diameter, height: diameter)
            // Les arrêts doublés gardent la bonne couleur sous les extrémités arrondies.
            Circle()
                .trim(from: 0, to: fill)
                .stroke(AngularGradient(stops: [
                    .init(color: mint, location: 0), .init(color: mintDeep, location: fill),
                    .init(color: mintDeep, location: 0.85), .init(color: mint, location: 0.85),
                    .init(color: mint, location: 1),
                ], center: .center), style: StrokeStyle(lineWidth: thickness, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .frame(width: diameter, height: diameter)

            Chip(size: 150, tint: .white, core: ink)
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
            let all = allProcesses()
            let mine = all.filter { !$0.isSystem }, system = all.filter { $0.isSystem }
            let sum: ([ProcGroup]) -> String = { fmt($0.reduce(0) { $0 + $1.bytes }) }
            let count: ([ProcGroup]) -> Int = { $0.reduce(0) { $0 + $1.pids.count } }
            print("Mes processus : \(sum(mine)) (\(count(mine)))  services système : \(sum(system)) (\(count(system)))")
            print("Les \(shortListCount) premiers : \(sum(Array(all.prefix(shortListCount))))  les \(max(all.count - shortListCount, 0)) autres : \(sum(Array(all.dropFirst(shortListCount))))")
            for g in all.prefix(25) {
                print("\(fmt(g.bytes))\t\(g.name)\t\(g.detail)\t\(g.canQuit ? "" : "[non quittable]")")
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
