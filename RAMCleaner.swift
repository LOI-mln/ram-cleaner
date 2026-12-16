import Foundation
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
    }
}
