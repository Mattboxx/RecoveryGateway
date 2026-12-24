"""Explicit consolidated OFFLINE validation; never imports/runs device tests.
Complete logs remain under ignored build/validation-*/. No flash/push/release.
"""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
DRIVERS='release_packaging device_session feature_preservation upstream_033 upstream_038 ntfy_stack ntfy_logic ntfy_transport ntfy_stream snmp_codec route_hook netif_hooks runtime_recovery portmap forwarding_transactions web_port tailnet_filter tailnet_state tailnet_api tailnet_core tailnet_sdk peer_dns ota_remote gateway_operations tailnet_authorization peer_convergence policy_protocols policy_reassembly policy_reassembly_sdk ops_core ops_api service_lease health_monitor development_plan candidate_observer'.split()
DRIVERS+=['json_guard','service_transfer','service_retry','capabilities','mqtt_discovery','web_security','config_profiles','service_check','mqtt_state','eth_uplink','mqtt_commands','cell_uplink','cell_quota','ap_traffic','web_access','usb_port','usb_session','layout_migration','storage_store','history_snapshot','tailnet_names','notify_channels','ddns','throughput','reg_auth','tunnel_slots','wg_allowed_ips','tailnet_identity','tailnet_access','ctrl_addr_cache','peer_nvs_writes','noise_upgrade','derp_aux','wg_hybrid','wg_tcpip_send','tailnet_leave','log_time','lan_sources','ml_udp_tcpip']
DRIVERS+=['soak_serial']
DRIVERS+=['lab_echo']
DRIVERS+=['gateway_benchmark']
DRIVERS+=['dhcps_dns','fourvia6_flows','fourvia6_forward','coredump_store']
# wg_rx_owned / wg_rx_sdk test the RX-ownership experiment (MicroLink branch
# perf/owned-rx-pbuf-20261029); dev.3 leaves that change out (no measured gain).
DRIVERS+=['wg_crypto_hotloop','ml_perf','wg_crypto_diff','wg_mgr_wake','poly1305_xtensa','chacha20_xtensa','forward_drop_counters','web_idle','build_identity','web_transfer','sdlog_memory_sink','sdlog_probe','derp_selection','tailnet_tcp','mesh_relay','mesh_relay_lifecycle','mesh_relay_runtime','mesh_relay_sdk','tailnet_event_text','control_loss_setting','tls_distrust','wg_rx_path','coord_session_end','derp_frame_read','stun_parse','dns_relay_upstream','wg_log_rate','fast_chksum','x25519','derp_rx_wait','wg_handshake','x25519_xtensa','x25519_pie','x25519_control','boot_timeline','netcheck_budget','notify_text','telegram_commands','tailnet_dns','keccak_xtensa']
DRIVERS+=['coord_recovery']
DRIVERS+=['lab_cleanup']
DRIVERS+=['candidate_ota_guard']
DRIVERS+=['v2_packaging','easy_install']
DRIVERS+=['license_compliance']
DRIVERS+=['license_remediation']
DRIVERS+=['task_memory']
DRIVERS+=['mqtt_activation']
DRIVERS+=['mqtt_power_event','power_history','remote_reply_text']
DRIVERS+=['mqtt_power_store']
DRIVERS+=['task_reaper']
DRIVERS+=['first_boot','password_crypto']
DRIVERS+=['socket_origin','reliability_audit','first_boot_reboot','lan_name','lan_mdns','index_variants','resp_headers','notify_store','nvs_flags','nvs_txn','release_list']
DRIVERS+=['ota_flash']
DRIVERS+=['sdlog_download']
DRIVERS+=['ota_local']
DRIVERS+=['ota_image','flash_guard']
DRIVERS+=['notify_delivery']
DRIVERS+=['notify_ui']
DRIVERS+=['notify_api']
DRIVERS+=['log_capture','routes_validation']
DRIVERS+=['power_diagnostics','power_diagnostics_ui']
DRIVERS+=['wifi_lease']
DRIVERS+=['wifi_scan']
DRIVERS+=['heartbeat']
DRIVERS+=['status_display']
# Drivers own their compiler switches. Discover their literal environment
# lookups so new fixture switches do not need a second registry.
SANITIZER_GET = re.compile(r"""\b(?:os\.environ\.get|os\.getenv)\(\s*['"]([A-Z][A-Z0-9_]*_SANITIZE)['"]""")


def sanitizer_flags(root, drivers):
    result = {}
    for name in drivers:
        path = root / "tools" / ("test_" + name + ".py")
        flags = sorted(set(SANITIZER_GET.findall(path.read_text(encoding="utf-8"))))
        if flags:
            result[name] = flags
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',action='store_true')
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--sanitizers',action='store_true')
    parser.add_argument('--only',help='Comma-separated driver stems, for targeted reruns')
    args=parser.parse_args()
    selected = args.only.split(',') if args.only else DRIVERS
    if any(name not in DRIVERS for name in selected):
        parser.error('Unknown offline driver')
    folder=ROOT/'build'/('validation-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'));folder.mkdir(parents=True)
    env=os.environ.copy()
    packages=Path.home()/'.platformio/packages'
    sdk_roots=list(sorted(packages.glob('framework-espidf*')))
    if env.get('IDF_PATH'):
        sdk_roots.insert(0, Path(env['IDF_PATH']))
    for package in sdk_roots:
        version_file=package/'tools/cmake/version.cmake'
        if not version_file.is_file():
            continue
        version=version_file.read_text(encoding='utf-8')
        if all(f'set(IDF_VERSION_{key} {value})' in version
               for key,value in (('MAJOR',6),('MINOR',1),('PATCH',1))):
            sdk=package/'components'
            env.setdefault('LWIP_SOURCE',str(sdk/'lwip/lwip'))
            env.setdefault('MBEDTLS_DIR',str(sdk/'mbedtls/mbedtls'))
            env.setdefault('ESP_SYSTEM_H',str(sdk/'esp_system/include/esp_system.h'))
            env.setdefault('PARTITION_TABLE_SOURCE',str(sdk/'partition_table/gen_esp32part.py'))
            env.setdefault('TLS_TEST_CA_BUNDLE',str(sdk/'mbedtls/esp_crt_bundle/cacrt_all.pem'))
            break
    managed=ROOT/'managed_components'
    for variable, relative in (
        ('CJSON_SOURCE', 'espressif__cjson/cJSON/cJSON.c'),
        ('MQTT_SOURCE', 'espressif__mqtt/mqtt_client.c'),
    ):
        source=managed/relative
        if source.is_file():
            env.setdefault(variable,str(source))
    enabled_sanitizers = {}
    if args.sanitizers:
        if os.name == 'nt':
            parser.error('Use Linux ASan/UBSan; do not mark unavailable Windows sanitizers as passed')
        enabled_sanitizers = sanitizer_flags(ROOT, selected)
        env.update({flag: '1' for flags in enabled_sanitizers.values() for flag in flags})
        env.setdefault('ASAN_OPTIONS', 'detect_leaks=1:halt_on_error=1')
        env.setdefault('UBSAN_OPTIONS', 'halt_on_error=1')
    results=[]
    def run(name,command,timeout=300):
        logfile=folder/(name+'.log')
        try:
            with logfile.open('w',encoding='utf-8') as log:
                options={'start_new_session':True} if os.name!='nt' else {
                    'creationflags':subprocess.CREATE_NEW_PROCESS_GROUP|subprocess.CREATE_NO_WINDOW}
                process=subprocess.Popen(command,cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,**options)
                try:code=process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    # Terminate only this runner's freshly created process tree.
                    if process.poll() is None:
                        if os.name=='nt':
                            subprocess.run(['taskkill','/PID',str(process.pid),'/T','/F'],stdout=log,stderr=subprocess.STDOUT,timeout=15)
                        else:os.killpg(process.pid,signal.SIGKILL)
                    try:process.wait(timeout=15)
                    except subprocess.TimeoutExpired:process.kill()
                    log.write('\nFAIL: validation timed out; owned test process tree stopped.\n')
                    code=1
            state='PASS' if code==0 else 'FAIL'
        except (OSError,subprocess.TimeoutExpired):state='FAIL'
        results.append(dict(name=name,status=state,log=logfile.name));print(state,name,flush=True)
        if state=='FAIL' and logfile.is_file():
            lines=logfile.read_text(encoding='utf-8',errors='replace').splitlines()
            important=[line for line in lines if 'error:' in line or 'AssertionError' in line or 'FAILED' in line]
            for line in (important[-4:] if important else lines[-4:]):print(line[:400],flush=True)
    if args.build:
        pio=shutil.which('platformio') or str(Path.home()/'.platformio/penv/Scripts/platformio.exe')
        env.setdefault('PLATFORMIO_BUILD_DIR',str(Path(os.environ.get('TEMP','/tmp'))/'mattboxx-esp32-build-0114'))
        run('firmware-build',[pio,'run','-e','esp32-s3'],900)
        if results[-1]['status']=='PASS':
            out=str(Path(env['PLATFORMIO_BUILD_DIR'])/'esp32-s3')
            run('image-provenance',[sys.executable,'tools/check_image_provenance.py',out])
            run('usb-ram-placement',[sys.executable,'tools/check_usb_ram_placement.py',out])
    if {'first_boot','password_crypto'}.intersection(selected) and env.get('MBEDTLS_DIR'):
        crypto_output=folder/'host-crypto'
        cmd=[sys.executable,str(ROOT/'tools/build_host_crypto.py'),
             '--mbedtls-dir',env['MBEDTLS_DIR'],'--output',str(crypto_output)]
        if args.sanitizers:
            cmd+=['--sanitizers']
        run('host-crypto-build',cmd,300)
        env['TFPSA_BUILD']=str(crypto_output)
    for name in selected:
        run(name,[sys.executable,str(ROOT/'tools'/('test_'+name+'.py'))])
    if not args.only:
        for name in ('sensitive_scanner','upstream_integration'):
            run(name,[sys.executable,'-m','unittest','discover','-s','tools','-p','test_'+name+'.py'])
        for name in ('control_validation','upstream_validation'):
            binary=folder/(name+('.exe' if os.name=='nt' else ''))
            flags=['-std=c11','-Wall','-Wextra','-Werror','-g']
            if args.sanitizers:flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
            run(name+'-compile',['gcc',*flags,str(ROOT/'tools'/('test_'+name+'.c')),'-o',str(binary)])
            if results[-1]['status']=='PASS':run(name,[str(binary)])
        run('site-build',[sys.executable,'tools/build_site.py','--check'])
        run('i18n-coverage',[sys.executable,'tools/i18n_extract.py','--check','90'])
        run('sensitive-history',[sys.executable,'tools/check_sensitive_data.py','--history'])
        run('sensitive-dependency',[sys.executable,'tools/check_sensitive_data.py','--repository','external/microlink'])
    if args.browser:
        runtime=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules'
        if runtime.is_dir():env.setdefault('NODE_PATH',str(runtime))
        run('browser',['node','tools/test_automation_ui.cjs'])
        run('login-no-flash',['node','tools/test_login_no_flash.cjs'])
        run('diag-connection-ui',['node','tools/test_diag_connection_ui.cjs'])
        run('status-dynamic',['node','tools/test_status_dynamic.cjs'])
        run('telegram-ui',['node','tools/test_telegram_ui.cjs'])
        run('nav-scroll-hint',['node','tools/test_nav_scroll_hint.cjs'])
        run('status-signature',['node','tools/test_status_signature.cjs'])
        run('settings-search',['node','tools/test_settings_search.cjs'])
        run('network-ap-ui',['node','tools/test_network_ap_ui.cjs'])
        run('mesh-relay-ui',['node','tools/test_mesh_relay_ui.cjs'])
        run('pq-ui',['node','tools/test_pq_ui.cjs'])
        run('heartbeat-ui',['node','tools/test_heartbeat_ui.cjs'])
        run('status-display-ui',['node','tools/test_status_display_ui.cjs'])
        run('setup-crypto',['node','tools/test_setup_crypto.cjs'])
        run('first-boot-ui',['node','tools/test_first_boot_ui.cjs'],900)
        run('site-browser',['node','tools/test_site_browser.cjs'],600)
        run('site-installer-mobile',['node','tools/test_site_installer_mobile.cjs'])
        run('ui-layout',['node','tools/test_ui_layout.cjs'],1200)
    summary=dict(results=results,build_requested=args.build,browser_requested=args.browser,
                 sanitizers_requested=args.sanitizers,
                 sanitizer_driver_flags=enabled_sanitizers,targeted_only=bool(args.only),
                 hardware_executed=False,release_qualified=False)
    (folder/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    failures=[r['name'] for r in results if r['status']=='FAIL']
    print('FAIL' if failures else 'PASS',str(len(results))+' checks; logs: '+str(folder))
    return bool(failures)

if __name__=='__main__':raise SystemExit(main())
