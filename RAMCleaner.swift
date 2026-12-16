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

        if let r = path.range(of: ".app/") {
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
    let s = gb >= 1
        ? String(format: "%.1f Go", gb)
        : String(format: "%.0f Mo", Double(bytes) / 1_048_576)
    return s.replacingOccurrences(of: ".", with: ",")
}

// MARK: - Entrée

@main
enum Main {
    static func main() {
        let m = readMemStats()
        print("Utilisée \(fmt(m.used)) / \(fmt(m.total))  apps=\(fmt(m.app)) système=\(fmt(m.wired)) compressée=\(fmt(m.compressed)) cache=\(fmt(m.cached)) swap=\(fmt(m.swapUsed)) pression=\(m.pressure)")
        for g in topProcesses(limit: 15) {
            print("\(fmt(g.bytes))\t\(g.name)\t\(g.detail)\t\(g.canQuit ? "" : "[système]")")
        }
    }
}
