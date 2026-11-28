find_package(Qt6 REQUIRED COMPONENTS Test)

qt_add_executable(m1_foundation_tests M1FoundationTests.cpp)
target_link_libraries(m1_foundation_tests PRIVATE interceptor_gui Qt6::Test)
add_test(NAME m1_foundation COMMAND m1_foundation_tests)
set_tests_properties(m1_foundation PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    TIMEOUT 30
)

qt_add_executable(m6_helper_status_gui_tests M6HelperStatusGuiTests.cpp)
target_link_libraries(m6_helper_status_gui_tests PRIVATE interceptor_gui Qt6::Test)
add_test(NAME m6_helper_status_gui COMMAND m6_helper_status_gui_tests)
set_tests_properties(m6_helper_status_gui PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    TIMEOUT 30
)

qt_add_executable(m6_helper_identity_tests M6HelperIdentityTests.cpp)
target_link_libraries(m6_helper_identity_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_helper_identity COMMAND m6_helper_identity_tests)
set_tests_properties(m6_helper_identity PROPERTIES TIMEOUT 30)

qt_add_executable(m2_proxy_tests M2ProxyTests.cpp)
target_link_libraries(m2_proxy_tests PRIVATE interceptor_proxy Qt6::Test)
add_test(NAME m2_proxy COMMAND m2_proxy_tests)
set_tests_properties(m2_proxy PROPERTIES TIMEOUT 60)

qt_add_executable(m6_transparent_proxy_readiness_tests M6TransparentProxyReadinessTests.cpp)
target_link_libraries(m6_transparent_proxy_readiness_tests PRIVATE
    interceptor_proxy interceptor_network Qt6::Test)
add_test(NAME m6_transparent_proxy_readiness COMMAND m6_transparent_proxy_readiness_tests)
set_tests_properties(m6_transparent_proxy_readiness PROPERTIES TIMEOUT 30)

qt_add_executable(m6_transparent_lab_demo_tests M6TransparentLabDemoTests.cpp)
target_link_libraries(m6_transparent_lab_demo_tests PRIVATE
    interceptor_gui interceptor_proxy interceptor_network Qt6::Test)
add_test(NAME m6_transparent_lab_demo COMMAND m6_transparent_lab_demo_tests)
set_tests_properties(m6_transparent_lab_demo PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    TIMEOUT 60
)

qt_add_executable(m6_pf_session_preview_cli_tests M6PfSessionPreviewCliTests.cpp)
target_link_libraries(m6_pf_session_preview_cli_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_session_preview_cli COMMAND m6_pf_session_preview_cli_tests)
set_tests_properties(m6_pf_session_preview_cli PROPERTIES TIMEOUT 30)

qt_add_executable(m6_mach_service_identity_preview_cli_tests
    M6MachServiceIdentityPreviewCliTests.cpp)
target_link_libraries(m6_mach_service_identity_preview_cli_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_mach_service_identity_preview_cli
    COMMAND m6_mach_service_identity_preview_cli_tests)
set_tests_properties(m6_mach_service_identity_preview_cli PROPERTIES TIMEOUT 30)

qt_add_executable(m6_transparent_proxy_probe_tests M6TransparentProxyProbeTests.cpp)
target_link_libraries(m6_transparent_proxy_probe_tests PRIVATE interceptor_proxy Qt6::Test)
add_test(NAME m6_transparent_proxy_probe COMMAND m6_transparent_proxy_probe_tests)
set_tests_properties(m6_transparent_proxy_probe PROPERTIES TIMEOUT 30)

qt_add_executable(m6_helper_pre_mutation_gate_tests M6HelperPreMutationGateTests.cpp)
target_link_libraries(m6_helper_pre_mutation_gate_tests PRIVATE interceptor_proxy Qt6::Test)
add_test(NAME m6_helper_pre_mutation_gate COMMAND m6_helper_pre_mutation_gate_tests)
set_tests_properties(m6_helper_pre_mutation_gate PROPERTIES TIMEOUT 30)

qt_add_executable(m6_mac_neighbor_identity_verifier_tests M6MacNeighborIdentityVerifierTests.cpp)
target_link_libraries(m6_mac_neighbor_identity_verifier_tests PRIVATE interceptor_proxy Qt6::Test)
add_test(NAME m6_mac_neighbor_identity_verifier COMMAND m6_mac_neighbor_identity_verifier_tests)
set_tests_properties(m6_mac_neighbor_identity_verifier PROPERTIES TIMEOUT 30)

qt_add_executable(m6_leased_helper_host_tests M6LeasedHelperHostTests.cpp)
target_link_libraries(m6_leased_helper_host_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_leased_helper_host COMMAND m6_leased_helper_host_tests)
set_tests_properties(m6_leased_helper_host PROPERTIES TIMEOUT 30)

qt_add_executable(m3_modification_tests M3ModificationTests.cpp)
target_link_libraries(m3_modification_tests PRIVATE interceptor_proxy Qt6::Test)
add_test(NAME m3_modification COMMAND m3_modification_tests)
set_tests_properties(m3_modification PROPERTIES TIMEOUT 60)

qt_add_executable(m4_network_tests M4NetworkTests.cpp)
target_link_libraries(m4_network_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m4_network COMMAND m4_network_tests)
set_tests_properties(m4_network PROPERTIES TIMEOUT 30)

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    add_test(NAME m0_fixture_integrity
        COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}" -p test_m0_fixtures.py -v
    )
    set_tests_properties(m0_fixture_integrity PROPERTIES TIMEOUT 30)

    add_test(NAME m6_launchd_artifact
        COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}" -p test_m6_launchd_artifact.py -v
    )
    set_tests_properties(m6_launchd_artifact PROPERTIES TIMEOUT 30)

    add_test(NAME signed_gui_review_staging
        COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}" -p test_stage_signed_gui_review.py -v
    )
    set_tests_properties(signed_gui_review_staging PROPERTIES TIMEOUT 60)

    add_test(NAME m6_launchd_helper_preflight
        COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}" -p test_preflight_launchd_helper.py -v
    )
    set_tests_properties(m6_launchd_helper_preflight PROPERTIES TIMEOUT 60)

    add_test(NAME m6_helper_dependency_preflight
        COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}" -p test_preflight_helper_dependencies.py -v
    )
    set_tests_properties(m6_helper_dependency_preflight PROPERTIES TIMEOUT 60)

    if(APPLE)
        add_test(NAME m6_codesign_smoke
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_m6_codesign_smoke.py"
                --app "$<TARGET_BUNDLE_DIR:llm_interceptor>"
                --preview-tool "$<TARGET_FILE:mach_service_identity_preview>"
        )
        set_tests_properties(m6_codesign_smoke PROPERTIES TIMEOUT 60)

        set(helper_dependency_expectation)
        if(INTERCEPTOR_SANITIZERS)
            set(helper_dependency_expectation --expect-non-system-runtime)
        endif()
        add_test(NAME m6_helper_package_codesign_smoke
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/test_m6_helper_package_codesign_smoke.py"
                --helper "$<TARGET_FILE:llm_interceptor_read_only_helper>"
                ${helper_dependency_expectation}
        )
        set_tests_properties(m6_helper_package_codesign_smoke PROPERTIES TIMEOUT 60)
    endif()
endif()

qt_add_executable(m5_inspection_tests M5InspectionTests.cpp)
target_link_libraries(m5_inspection_tests PRIVATE interceptor_gui interceptor_inspection interceptor_proxy Qt6::Test)
add_test(NAME m5_inspection COMMAND m5_inspection_tests)
set_tests_properties(m5_inspection PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    TIMEOUT 120
)

qt_add_executable(m6_lab_preflight_tests M6LabPreflightTests.cpp)
target_link_libraries(m6_lab_preflight_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_lab_preflight COMMAND m6_lab_preflight_tests)
set_tests_properties(m6_lab_preflight PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_diagnostics_tests M6PfDiagnosticsTests.cpp)
target_link_libraries(m6_pf_diagnostics_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_diagnostics COMMAND m6_pf_diagnostics_tests)
set_tests_properties(m6_pf_diagnostics PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_readiness_cli_tests M6PfReadinessCliTests.cpp)
target_link_libraries(m6_pf_readiness_cli_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_readiness_cli COMMAND m6_pf_readiness_cli_tests)
set_tests_properties(m6_pf_readiness_cli PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_attachment_preparation_cli_tests M6PfAttachmentPreparationCliTests.cpp)
target_link_libraries(m6_pf_attachment_preparation_cli_tests PRIVATE interceptor_network Qt6::Test)
target_compile_definitions(m6_pf_attachment_preparation_cli_tests PRIVATE
    INTERCEPTOR_TEST_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
)
add_test(NAME m6_pf_attachment_preparation_cli COMMAND m6_pf_attachment_preparation_cli_tests)
set_tests_properties(m6_pf_attachment_preparation_cli PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_attachment_merge_cli_tests M6PfAttachmentMergeCliTests.cpp)
target_link_libraries(m6_pf_attachment_merge_cli_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_attachment_merge_cli COMMAND m6_pf_attachment_merge_cli_tests)
set_tests_properties(m6_pf_attachment_merge_cli PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_enable_reference_owner_tests M6PfEnableReferenceOwnerTests.cpp)
target_link_libraries(m6_pf_enable_reference_owner_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_enable_reference_owner COMMAND m6_pf_enable_reference_owner_tests)
set_tests_properties(m6_pf_enable_reference_owner PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_enable_reference_journal_tests M6PfEnableReferenceJournalTests.cpp)
target_link_libraries(m6_pf_enable_reference_journal_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_enable_reference_journal COMMAND m6_pf_enable_reference_journal_tests)
set_tests_properties(m6_pf_enable_reference_journal PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_enable_reference_recovery_coordinator_tests
    M6PfEnableReferenceRecoveryCoordinatorTests.cpp)
target_link_libraries(m6_pf_enable_reference_recovery_coordinator_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_pf_enable_reference_recovery_coordinator
    COMMAND m6_pf_enable_reference_recovery_coordinator_tests)
set_tests_properties(m6_pf_enable_reference_recovery_coordinator PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_enable_reference_qprocess_runner_tests
    M6PfEnableReferenceQProcessRunnerTests.cpp)
target_link_libraries(m6_pf_enable_reference_qprocess_runner_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_pf_enable_reference_qprocess_runner
    COMMAND m6_pf_enable_reference_qprocess_runner_tests)
set_tests_properties(m6_pf_enable_reference_qprocess_runner PROPERTIES TIMEOUT 45)

qt_add_executable(m6_route_neighbor_diagnostics_tests M6RouteNeighborDiagnosticsTests.cpp)
target_link_libraries(m6_route_neighbor_diagnostics_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_route_neighbor_diagnostics COMMAND m6_route_neighbor_diagnostics_tests)
set_tests_properties(m6_route_neighbor_diagnostics PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_anchor_operations_tests M6PfAnchorOperationsTests.cpp)
target_link_libraries(m6_pf_anchor_operations_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_anchor_operations COMMAND m6_pf_anchor_operations_tests)
set_tests_properties(m6_pf_anchor_operations PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_anchor_qprocess_runner_tests M6PfAnchorQProcessRunnerTests.cpp)
target_link_libraries(m6_pf_anchor_qprocess_runner_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_anchor_qprocess_runner COMMAND m6_pf_anchor_qprocess_runner_tests)
set_tests_properties(m6_pf_anchor_qprocess_runner PROPERTIES TIMEOUT 30)

qt_add_executable(m6_unix_peer_credentials_tests M6UnixPeerCredentialsTests.cpp)
target_link_libraries(m6_unix_peer_credentials_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_unix_peer_credentials COMMAND m6_unix_peer_credentials_tests)
set_tests_properties(m6_unix_peer_credentials PROPERTIES TIMEOUT 30)

qt_add_executable(m6_mach_service_peer_authenticator_tests
    M6MachServicePeerAuthenticatorTests.cpp)
target_link_libraries(m6_mach_service_peer_authenticator_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_mach_service_peer_authenticator
    COMMAND m6_mach_service_peer_authenticator_tests)
set_tests_properties(m6_mach_service_peer_authenticator PROPERTIES TIMEOUT 30)

qt_add_executable(m6_xpc_control_request_gate_tests M6XpcControlRequestGateTests.cpp)
target_link_libraries(m6_xpc_control_request_gate_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_xpc_control_request_gate
    COMMAND m6_xpc_control_request_gate_tests)
set_tests_properties(m6_xpc_control_request_gate PROPERTIES TIMEOUT 30)

qt_add_executable(m6_xpc_read_only_service_listener_tests
    M6XpcReadOnlyServiceListenerTests.cpp)
target_link_libraries(m6_xpc_read_only_service_listener_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_xpc_read_only_service_listener
    COMMAND m6_xpc_read_only_service_listener_tests)
set_tests_properties(m6_xpc_read_only_service_listener PROPERTIES TIMEOUT 30)

qt_add_executable(m6_xpc_read_only_service_client_tests
    M6XpcReadOnlyServiceClientTests.cpp)
target_link_libraries(m6_xpc_read_only_service_client_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_xpc_read_only_service_client
    COMMAND m6_xpc_read_only_service_client_tests)
set_tests_properties(m6_xpc_read_only_service_client PROPERTIES TIMEOUT 30)

qt_add_executable(m6_launchd_mach_service_bootstrap_tests
    M6LaunchdMachServiceBootstrapTests.cpp)
target_link_libraries(m6_launchd_mach_service_bootstrap_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_launchd_mach_service_bootstrap
    COMMAND m6_launchd_mach_service_bootstrap_tests)
set_tests_properties(m6_launchd_mach_service_bootstrap PROPERTIES TIMEOUT 30)

qt_add_executable(m6_unix_socket_command_transport_tests M6UnixSocketCommandTransportTests.cpp)
target_link_libraries(m6_unix_socket_command_transport_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_unix_socket_command_transport COMMAND m6_unix_socket_command_transport_tests)
set_tests_properties(m6_unix_socket_command_transport PROPERTIES TIMEOUT 30)

qt_add_executable(m6_leased_unix_socket_command_transport_tests
    M6LeasedUnixSocketCommandTransportTests.cpp)
target_link_libraries(m6_leased_unix_socket_command_transport_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_leased_unix_socket_command_transport
    COMMAND m6_leased_unix_socket_command_transport_tests)
set_tests_properties(m6_leased_unix_socket_command_transport PROPERTIES TIMEOUT 30)

qt_add_executable(m6_host_session_lease_tests M6HostSessionLeaseTests.cpp)
target_link_libraries(m6_host_session_lease_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_host_session_lease COMMAND m6_host_session_lease_tests)
set_tests_properties(m6_host_session_lease PROPERTIES TIMEOUT 30)

qt_add_executable(m6_installed_helper_bootstrap_tests M6InstalledHelperBootstrapTests.cpp)
target_link_libraries(m6_installed_helper_bootstrap_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_installed_helper_bootstrap COMMAND m6_installed_helper_bootstrap_tests)
set_tests_properties(m6_installed_helper_bootstrap PROPERTIES TIMEOUT 30)

qt_add_executable(m6_installed_helper_process_tests M6InstalledHelperProcessTests.cpp)
target_link_libraries(m6_installed_helper_process_tests PRIVATE Qt6::Test)
target_compile_definitions(m6_installed_helper_process_tests PRIVATE
    INTERCEPTOR_HELPER_EXECUTABLE="$<TARGET_FILE:llm_interceptor_helper>")
add_dependencies(m6_installed_helper_process_tests llm_interceptor_helper)
add_test(NAME m6_installed_helper_process COMMAND m6_installed_helper_process_tests)
set_tests_properties(m6_installed_helper_process PROPERTIES TIMEOUT 30)

qt_add_executable(m6_trusted_bootstrap_handoff_tests M6TrustedBootstrapHandoffTests.cpp)
target_link_libraries(m6_trusted_bootstrap_handoff_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_trusted_bootstrap_handoff COMMAND m6_trusted_bootstrap_handoff_tests)
set_tests_properties(m6_trusted_bootstrap_handoff PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_recovery_journal_tests M6PfRecoveryJournalTests.cpp)
target_link_libraries(m6_pf_recovery_journal_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_recovery_journal COMMAND m6_pf_recovery_journal_tests)
set_tests_properties(m6_pf_recovery_journal PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_anchor_recovery_coordinator_tests M6PfAnchorRecoveryCoordinatorTests.cpp)
target_link_libraries(m6_pf_anchor_recovery_coordinator_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_anchor_recovery_coordinator COMMAND m6_pf_anchor_recovery_coordinator_tests)
set_tests_properties(m6_pf_anchor_recovery_coordinator PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_anchor_recovery_system_operations_tests
    M6PfAnchorRecoverySystemOperationsTests.cpp)
target_link_libraries(m6_pf_anchor_recovery_system_operations_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_pf_anchor_recovery_system_operations
    COMMAND m6_pf_anchor_recovery_system_operations_tests)
set_tests_properties(m6_pf_anchor_recovery_system_operations PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_enable_reference_system_operations_tests
    M6PfEnableReferenceSystemOperationsTests.cpp)
target_link_libraries(m6_pf_enable_reference_system_operations_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_pf_enable_reference_system_operations
    COMMAND m6_pf_enable_reference_system_operations_tests)
set_tests_properties(m6_pf_enable_reference_system_operations PROPERTIES TIMEOUT 30)

qt_add_executable(m6_pf_anchor_cleanup_verifier_tests M6PfAnchorCleanupVerifierTests.cpp)
target_link_libraries(m6_pf_anchor_cleanup_verifier_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_pf_anchor_cleanup_verifier COMMAND m6_pf_anchor_cleanup_verifier_tests)
set_tests_properties(m6_pf_anchor_cleanup_verifier PROPERTIES TIMEOUT 30)

qt_add_executable(m6_helper_session_identity_tests M6HelperSessionIdentityTests.cpp)
target_link_libraries(m6_helper_session_identity_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_helper_session_identity COMMAND m6_helper_session_identity_tests)
set_tests_properties(m6_helper_session_identity PROPERTIES TIMEOUT 30)

qt_add_executable(m6_arp_neighbor_adapter_tests M6ArpNeighborAdapterTests.cpp)
target_link_libraries(m6_arp_neighbor_adapter_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_arp_neighbor_adapter COMMAND m6_arp_neighbor_adapter_tests)
set_tests_properties(m6_arp_neighbor_adapter PROPERTIES TIMEOUT 30)

qt_add_executable(m6_arp_lab_probe_plan_tests M6ArpLabProbePlanTests.cpp)
target_link_libraries(m6_arp_lab_probe_plan_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_arp_lab_probe_plan COMMAND m6_arp_lab_probe_plan_tests)
set_tests_properties(m6_arp_lab_probe_plan PROPERTIES TIMEOUT 30)

qt_add_executable(m6_arp_lab_probe_runner_tests M6ArpLabProbeRunnerTests.cpp)
target_link_libraries(m6_arp_lab_probe_runner_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_arp_lab_probe_runner COMMAND m6_arp_lab_probe_runner_tests)
set_tests_properties(m6_arp_lab_probe_runner PROPERTIES TIMEOUT 30)

if(APPLE)
    qt_add_executable(m6_mac_bpf_arp_packet_io_tests M6MacBpfArpPacketIoTests.cpp)
    target_link_libraries(m6_mac_bpf_arp_packet_io_tests PRIVATE interceptor_network Qt6::Test)
    add_test(NAME m6_mac_bpf_arp_packet_io COMMAND m6_mac_bpf_arp_packet_io_tests)
    set_tests_properties(m6_mac_bpf_arp_packet_io PROPERTIES TIMEOUT 30)

    qt_add_executable(m6_arp_lab_probe_cli_tests M6ArpLabProbeCliTests.cpp)
    target_link_libraries(m6_arp_lab_probe_cli_tests PRIVATE interceptor_network Qt6::Test)
    add_test(NAME m6_arp_lab_probe_cli COMMAND m6_arp_lab_probe_cli_tests)
    set_tests_properties(m6_arp_lab_probe_cli PROPERTIES TIMEOUT 60)
endif()

qt_add_executable(m6_helper_lifecycle_runtime_tests M6HelperLifecycleRuntimeTests.cpp)
target_link_libraries(m6_helper_lifecycle_runtime_tests PRIVATE interceptor_network Qt6::Test)
add_test(NAME m6_helper_lifecycle_runtime COMMAND m6_helper_lifecycle_runtime_tests)
set_tests_properties(m6_helper_lifecycle_runtime PROPERTIES TIMEOUT 90)

qt_add_executable(m6_xpc_session_control_grammar_tests M6XpcSessionControlGrammarTests.cpp)
target_link_libraries(m6_xpc_session_control_grammar_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_xpc_session_control_grammar
    COMMAND m6_xpc_session_control_grammar_tests)
set_tests_properties(m6_xpc_session_control_grammar PROPERTIES TIMEOUT 30)

qt_add_executable(m6_xpc_session_control_reply_tests M6XpcSessionControlReplyTests.cpp)
target_link_libraries(m6_xpc_session_control_reply_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_xpc_session_control_reply
    COMMAND m6_xpc_session_control_reply_tests)
set_tests_properties(m6_xpc_session_control_reply PROPERTIES TIMEOUT 30)

qt_add_executable(m6_xpc_installed_start_grammar_tests
    M6XpcInstalledStartGrammarTests.cpp)
target_link_libraries(m6_xpc_installed_start_grammar_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_xpc_installed_start_grammar
    COMMAND m6_xpc_installed_start_grammar_tests)
set_tests_properties(m6_xpc_installed_start_grammar PROPERTIES TIMEOUT 30)

qt_add_executable(m6_installed_session_control_core_tests
    M6InstalledSessionControlCoreTests.cpp)
target_link_libraries(m6_installed_session_control_core_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test)
add_test(NAME m6_installed_session_control_core
    COMMAND m6_installed_session_control_core_tests)
set_tests_properties(m6_installed_session_control_core PROPERTIES TIMEOUT 30)

qt_add_executable(m6_xpc_session_control_integration_tests
    M6XpcSessionControlIntegrationTests.cpp)
target_link_libraries(m6_xpc_session_control_integration_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_xpc_session_control_integration
    COMMAND m6_xpc_session_control_integration_tests)
set_tests_properties(m6_xpc_session_control_integration PROPERTIES TIMEOUT 90)

qt_add_executable(m6_installed_scoped_operations_tests M6InstalledScopedOperationsTests.cpp)
target_link_libraries(m6_installed_scoped_operations_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test Qt6::Network)
add_test(NAME m6_installed_scoped_operations
    COMMAND m6_installed_scoped_operations_tests)
set_tests_properties(m6_installed_scoped_operations PROPERTIES TIMEOUT 60)

qt_add_executable(m6_posix_spawn_child_process_tests M6PosixSpawnChildProcessTests.cpp)
target_link_libraries(m6_posix_spawn_child_process_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_posix_spawn_child_process
    COMMAND m6_posix_spawn_child_process_tests)
set_tests_properties(m6_posix_spawn_child_process PROPERTIES TIMEOUT 60)

qt_add_executable(m6_transparent_session_gui_tests M6TransparentSessionGuiTests.cpp)
target_link_libraries(m6_transparent_session_gui_tests PRIVATE
    interceptor_gui Qt6::Test Qt6::Network)
add_test(NAME m6_transparent_session_gui COMMAND m6_transparent_session_gui_tests)
set_tests_properties(m6_transparent_session_gui PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    TIMEOUT 60
)

qt_add_executable(m6_transparent_session_flow_tests M6TransparentSessionFlowTests.cpp)
target_link_libraries(m6_transparent_session_flow_tests PRIVATE
    interceptor_gui Qt6::Test Qt6::Network)
add_test(NAME m6_transparent_session_flow COMMAND m6_transparent_session_flow_tests)
set_tests_properties(m6_transparent_session_flow PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    TIMEOUT 90
)

qt_add_executable(m6_helper_watchdog_injection_tests M6HelperWatchdogInjectionTests.cpp)
target_link_libraries(m6_helper_watchdog_injection_tests PRIVATE
    interceptor_network Qt6::Test)
add_test(NAME m6_helper_watchdog_injection
    COMMAND m6_helper_watchdog_injection_tests)
set_tests_properties(m6_helper_watchdog_injection PROPERTIES TIMEOUT 30)

qt_add_executable(m6_installed_scoped_teardown_tests M6InstalledScopedTeardownTests.cpp)
target_link_libraries(m6_installed_scoped_teardown_tests PRIVATE
    interceptor_read_only_xpc Qt6::Test Qt6::Network)
add_test(NAME m6_installed_scoped_teardown
    COMMAND m6_installed_scoped_teardown_tests)
set_tests_properties(m6_installed_scoped_teardown PROPERTIES TIMEOUT 60)
