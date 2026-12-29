"""Research-derived privacy concepts, never collectors or native query recipes.

The 128 concepts reflect the public post's separately numbered Desktop and CLI
items. They are not a mapping of the 153 queries to 136 observed output fields.
"""
from dataclasses import dataclass

SOURCE = "https://x.com/wildvariable01/status/2137028909870858703"
RESEARCH = "https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md"
# Stable public concept identifiers. No actual values are accepted or acquired.
GROUPS = {
    "locale": """system_language
region_setting
time_zone
clock_sync_configuration""",
    "device_identity": """os_machine_identifier
diagnostic_machine_identifier
os_product_identifier
installation_date
hardware_profile_identifier
boot_identifier
hardware_endorsement_public_key
hardware_storage_public_key
persistent_random_identifier
hardware_attestation_proof""",
    "hardware": """processor_model
processor_architecture
processor_core_count
processor_revision
processor_topology
memory_capacity
graphics_vendor
graphics_device_identifier
graphics_driver
storage_model
home_volume_capacity
mainboard_metadata
firmware_vendor
firmware_model
acpi_metadata
smbios_metadata
display_properties
audio_device_properties""",
    "network": """interface_inventory
local_address_inventory
listening_port_inventory
dns_configuration
proxy_configuration
proxy_resolution
proxy_family_hint
alternate_proxy_family_hint
tls_trust_environment
private_root_certificate_presence
host_resolution_override
remote_desktop_status
remote_shell_status
directory_domain_membership
cloud_directory_membership""",
    "user_activity": """keyboard_event_count
pointer_event_count
system_uptime
idle_time_bucket
screen_lock_state
battery_power_state
remote_session_state
session_type
local_account_name
administrator_account_name
environment_metadata
user_privilege
group_membership""",
    "security_posture": """os_release
os_build
os_activation
license_state
volume_license_metadata
developer_mode
preview_channel_state
secure_boot_state
tpm_state
disk_encryption_state
endpoint_protection_state
realtime_protection_state
tamper_protection_state
signature_database_state
third_party_security_products
security_provider_inventory
code_integrity_policy
test_signature_state""",
    "virtualization": """vmware_environment
virtualbox_environment
qemu_environment
parallels_environment
xen_environment
aws_environment
google_cloud_environment
azure_environment
hypervisor_presence
sandbox_environment""",
    "application_runtime": """client_release
installation_channel
build_age
startup_duration
autostart_configuration
elevated_execution
graphics_acceleration
developer_tools_state
debugger_presence
launch_argument_metadata
loaded_module_inventory
application_data_location
custom_data_location
credential_storage_backend
node_runtime_version
electron_runtime_version
injection_indicators
hook_indicators
headless_state
network_redirection_indicators
clock_manipulation_indicators""",
    "cli_context": """cli_device_identifier
cli_account_identifier
cli_session_identifier
cli_email_address
cli_subscription_tier
working_directory_location
shell_type
terminal_type
package_manager_type
process_cpu_usage
process_memory_usage
repository_branch
repository_author
repository_changed_files
repository_recent_history
repository_commit_metadata
repository_remote_digest
custom_service_domain
gateway_software_type""",
}

HIGH_SENSITIVITY = frozenset({
    "device_identity", "network", "user_activity", "cli_context", "security_posture",
})
# Broad markers for offline static review. They do not establish a call site,
# operating-system use, actual collection, or a transfer.
STATIC_RULES = {
    "locale": (b"getLocale", b"resolvedOptions().timeZone"),
    "device_identity": (b"MachineGuid", b"device_attestation_", b"machineId"),
    "hardware": (b"getSystemMemoryInfo", b"getGPUInfo", b"SMBIOS"),
    "network": (b"networkInterfaces", b"proxyConfig", b"getSystemProxy"),
    "user_activity": (b"getSystemIdleTime", b"getSystemIdleState", b"inputEventCount"),
    "security_posture": (b"SecureBoot", b"BitLocker", b"Defender"),
    "virtualization": (b"hypervisor", b"VMware", b"VirtualBox"),
    "application_runtime": (b"getAppPath", b"app.getPath", b"process.argv"),
    "cli_context": (b"process.cwd", b"repository_remote", b"session_id"),
}

@dataclass(frozen=True)
class Concept:
    identifier: str
    category: str
    surface: str
    sensitivity: str

CONCEPTS = {
    field: Concept(field, group, "cli" if group == "cli_context" else "desktop",
                   "sensitive" if group in HIGH_SENSITIVITY else "contextual")
    for group, fields in GROUPS.items()
    for field in fields.splitlines()
}


def catalog():
    return {"schema": "umber-finch.privacy-taxonomy/v1", "source": SOURCE,
            "technical_source": RESEARCH,
            "counts": {group: len(fields.splitlines()) for group, fields in GROUPS.items()},
            "concepts": [vars(CONCEPTS[k]) for k in sorted(CONCEPTS)],
            "limitations": ["Research concepts, not observed facts on this computer.",
                            "Desktop and CLI are distinct surfaces.",
                            "The public list does not map each native query to report fields."]}


def static_candidates(data, rules=STATIC_RULES):
    return {group for group, patterns in rules.items() if any(pattern in data for pattern in patterns)}
