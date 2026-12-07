// Darwin's mach task_info as Swift imports it from the iOS SDK (mach/task_info.h): only what
// StatsBoard.swift uses. The field layout up to limit_bytes_remaining follows the SDK, so
// MemoryLayout offsets match the device's revision counts (TASK_VM_INFO_REV1_COUNT 38, REV3 84, REV4 86 words).
typealias natural_t = UInt32
typealias integer_t = Int32
typealias mach_msg_type_number_t = natural_t
typealias kern_return_t = Int32
typealias mach_port_t = natural_t
typealias task_name_t = mach_port_t
typealias task_flavor_t = natural_t
typealias task_info_t = UnsafeMutablePointer<integer_t>
typealias mach_vm_size_t = UInt64
typealias mach_vm_address_t = UInt64
var mach_task_self_: mach_port_t = 0
var TASK_VM_INFO: Int32 { 22 }
var KERN_SUCCESS: Int32 { 0 }
struct task_vm_info {
    var virtual_size: mach_vm_size_t = 0
    var region_count: integer_t = 0
    var page_size: integer_t = 0
    var resident_size: mach_vm_size_t = 0
    var resident_size_peak: mach_vm_size_t = 0
    var device: mach_vm_size_t = 0
    var device_peak: mach_vm_size_t = 0
    var `internal`: mach_vm_size_t = 0
    var internal_peak: mach_vm_size_t = 0
    var external: mach_vm_size_t = 0
    var external_peak: mach_vm_size_t = 0
    var reusable: mach_vm_size_t = 0
    var reusable_peak: mach_vm_size_t = 0
    var purgeable_volatile_pmap: mach_vm_size_t = 0
    var purgeable_volatile_resident: mach_vm_size_t = 0
    var purgeable_volatile_virtual: mach_vm_size_t = 0
    var compressed: mach_vm_size_t = 0
    var compressed_peak: mach_vm_size_t = 0
    var compressed_lifetime: mach_vm_size_t = 0
    var phys_footprint: mach_vm_size_t = 0
    var min_address: mach_vm_address_t = 0
    var max_address: mach_vm_address_t = 0
    var ledger_phys_footprint_peak: Int64 = 0
    var ledger_purgeable_nonvolatile: Int64 = 0
    var ledger_purgeable_novolatile_compressed: Int64 = 0
    var ledger_purgeable_volatile: Int64 = 0
    var ledger_purgeable_volatile_compressed: Int64 = 0
    var ledger_tag_network_nonvolatile: Int64 = 0
    var ledger_tag_network_nonvolatile_compressed: Int64 = 0
    var ledger_tag_network_volatile: Int64 = 0
    var ledger_tag_network_volatile_compressed: Int64 = 0
    var ledger_tag_media_footprint: Int64 = 0
    var ledger_tag_media_footprint_compressed: Int64 = 0
    var ledger_tag_media_nofootprint: Int64 = 0
    var ledger_tag_media_nofootprint_compressed: Int64 = 0
    var ledger_tag_graphics_footprint: Int64 = 0
    var ledger_tag_graphics_footprint_compressed: Int64 = 0
    var ledger_tag_graphics_nofootprint: Int64 = 0
    var ledger_tag_graphics_nofootprint_compressed: Int64 = 0
    var ledger_tag_neural_footprint: Int64 = 0
    var ledger_tag_neural_footprint_compressed: Int64 = 0
    var ledger_tag_neural_nofootprint: Int64 = 0
    var ledger_tag_neural_nofootprint_compressed: Int64 = 0
    var limit_bytes_remaining: UInt64 = 0
    var decompressions: integer_t = 0
}
typealias task_vm_info_data_t = task_vm_info
func task_info(_ target_task: task_name_t, _ flavor: task_flavor_t, _ task_info_out: task_info_t!,
               _ task_info_outCnt: UnsafeMutablePointer<mach_msg_type_number_t>!) -> kern_return_t { 0 }
var TASK_POWER_INFO: Int32 { 21 }
struct task_power_info {
    var total_user: UInt64 = 0
    var total_system: UInt64 = 0
    var task_interrupt_wakeups: UInt64 = 0
    var task_platform_idle_wakeups: UInt64 = 0
    var task_timer_wakeups_bin_1: UInt64 = 0
    var task_timer_wakeups_bin_2: UInt64 = 0
}
typealias task_power_info_data_t = task_power_info
