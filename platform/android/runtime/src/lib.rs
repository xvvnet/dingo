//! JNI entry points and process wiring for the Android application.
//!
//! The UI process owns only NSH and a small Binder bridge. The `:vpn` process owns the
//! process-global `OperatorManager`, the Android tunnel manager, and the Keystore backend.

mod nsh;
mod tunnel;

#[cfg(not(target_os = "android"))]
pub fn host_check() {}

#[cfg(target_os = "android")]
mod android {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};

    use dingo_core::host::HostBridge;
    use dingo_core::operator::{OperatorManager, OperatorRequest, RequestContext};
    use dingo_core::storage::KeychainBackend;
    use dingo_core::types::{ClientRequest, HostRequest, HostResponse};
    use jni::JNIEnv;
    use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
    use jni::sys::{jboolean, jint, jlong, jobject};

    use crate::tunnel::{AndroidTunnelManager, RealAndroidEngineFactory, SystemClock, VpnHostOps};

    const VPN_HOST: &str = "net/xvv/dingo/vpn/VpnHost";
    const VPN_CLIENT: &str = "net/xvv/dingo/vpn/VpnClient";
    const APK_UPDATES: &str = "net/xvv/dingo/update/ApkUpdates";
    const KEYSTORE: &str = "net/xvv/dingo/storage/KeystoreStorage";

    static JVM: OnceLock<jni::JavaVM> = OnceLock::new();
    static APP: OnceLock<GlobalRef> = OnceLock::new();
    // A native worker thread is attached without the application's class loader. Resolve app
    // classes during JNI initialization on the Java thread and reuse global class references.
    static VPN_HOST_CLASS: OnceLock<GlobalRef> = OnceLock::new();
    static VPN_CLIENT_CLASS: OnceLock<GlobalRef> = OnceLock::new();
    static APK_UPDATES_CLASS: OnceLock<GlobalRef> = OnceLock::new();
    static KEYSTORE_CLASS: OnceLock<GlobalRef> = OnceLock::new();
    static VPN_RUNTIME: OnceLock<VpnRuntime> = OnceLock::new();

    struct VpnRuntime {
        manager: Arc<OperatorManager>,
        tunnel: Arc<AndroidTunnelManager<RealAndroidEngineFactory, JavaVpnHost, SystemClock>>,
    }

    #[derive(Clone)]
    struct JavaVpnHost;

    impl JavaVpnHost {
        fn call_bool(name: &str, args: &[JValue<'_, '_>]) -> Result<bool, String> {
            with_env(|env| {
                let class = VPN_HOST_CLASS
                    .get()
                    .ok_or_else(|| "VpnHost class is not initialized.".to_owned())?;
                let value = env
                    .call_static_method(class, name, "(I)Z", args)
                    .map_err(|e| format!("VpnHost.{name} failed: {e}"))?;
                value
                    .z()
                    .map_err(|e| format!("VpnHost.{name} returned an invalid value: {e}"))
            })
        }
    }

    impl VpnHostOps for JavaVpnHost {
        fn establish(&self, ipv6: bool) -> Result<OwnedFd, String> {
            let value = with_env(|env| {
                let class = VPN_HOST_CLASS
                    .get()
                    .ok_or_else(|| "VpnHost class is not initialized.".to_owned())?;
                let value = env
                    .call_static_method(class, "establish", "(Z)I", &[JValue::Bool(ipv6 as u8)])
                    .map_err(|e| format!("VpnHost.establish failed: {e}"))?;
                value
                    .i()
                    .map_err(|e| format!("VpnHost.establish returned an invalid fd: {e}"))
            })?;
            if value < 0 {
                return Err(with_env(|env| {
                    let class = VPN_HOST_CLASS
                        .get()
                        .ok_or_else(|| "VpnHost class is not initialized.".to_owned())?;
                    let value = env
                        .call_static_method(class, "lastError", "()Ljava/lang/String;", &[])
                        .map_err(|e| e.to_string())?;
                    let obj = value.l().map_err(|e| e.to_string())?;
                    if obj.is_null() {
                        Ok("Could not establish the Android VPN interface.".to_owned())
                    } else {
                        env.get_string(&JString::from(obj))
                            .map(|s| s.to_string_lossy().into_owned())
                            .map_err(|e| e.to_string())
                    }
                })
                .unwrap_or_else(|_| "Could not establish the Android VPN interface.".to_owned()));
            }
            // SAFETY: VpnHost.detachFd transfers ownership of this descriptor to Rust.
            Ok(unsafe { OwnedFd::from_raw_fd(value) })
        }

        fn protect(&self, fd: i32) -> bool {
            Self::call_bool("protect", &[JValue::Int(fd)]).unwrap_or(false)
        }

        fn stop(&self) {
            let _ = with_env(|env| {
                let class = VPN_HOST_CLASS
                    .get()
                    .ok_or_else(|| "VpnHost class is not initialized.".to_owned())?;
                env.call_static_method(class, "stop", "()V", &[])
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            });
        }
    }

    struct JavaKeychain;

    impl KeychainBackend for JavaKeychain {
        fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
            with_env(|env| {
                let service = env.new_string(service).map_err(|e| e.to_string())?;
                let account = env.new_string(account).map_err(|e| e.to_string())?;
                let service_obj = JObject::from(service);
                let account_obj = JObject::from(account);
                let value = env
                    .call_static_method(
                        KEYSTORE_CLASS.get().ok_or_else(|| {
                            "KeystoreStorage class is not initialized.".to_owned()
                        })?,
                        "getItem",
                        "(Ljava/lang/String;Ljava/lang/String;)[B",
                        &[JValue::Object(&service_obj), JValue::Object(&account_obj)],
                    )
                    .map_err(|e| format!("Keystore read failed: {e}"))?;
                let obj = value.l().map_err(|e| e.to_string())?;
                if obj.is_null() {
                    return Ok(None);
                }
                let bytes = env
                    .convert_byte_array(JByteArray::from(obj))
                    .map_err(|e| e.to_string())?;
                Ok(Some(bytes))
            })
        }

        fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
            with_env(|env| {
                let service = env.new_string(service).map_err(|e| e.to_string())?;
                let account = env.new_string(account).map_err(|e| e.to_string())?;
                let bytes = env
                    .byte_array_from_slice(value)
                    .map_err(|e| e.to_string())?;
                let service_obj = JObject::from(service);
                let account_obj = JObject::from(account);
                let bytes_obj = JObject::from(bytes);
                env.call_static_method(
                    KEYSTORE_CLASS
                        .get()
                        .ok_or_else(|| "KeystoreStorage class is not initialized.".to_owned())?,
                    "setItem",
                    "(Ljava/lang/String;Ljava/lang/String;[B)V",
                    &[
                        JValue::Object(&service_obj),
                        JValue::Object(&account_obj),
                        JValue::Object(&bytes_obj),
                    ],
                )
                .map(|_| ())
                .map_err(|e| format!("Keystore write failed: {e}"))
            })
        }

        fn delete_item(&self, service: &str, account: &str) -> Result<(), String> {
            with_env(|env| {
                let service = env.new_string(service).map_err(|e| e.to_string())?;
                let account = env.new_string(account).map_err(|e| e.to_string())?;
                let service_obj = JObject::from(service);
                let account_obj = JObject::from(account);
                env.call_static_method(
                    KEYSTORE_CLASS
                        .get()
                        .ok_or_else(|| "KeystoreStorage class is not initialized.".to_owned())?,
                    "deleteItem",
                    "(Ljava/lang/String;Ljava/lang/String;)V",
                    &[JValue::Object(&service_obj), JValue::Object(&account_obj)],
                )
                .map(|_| ())
                .map_err(|e| format!("Keystore delete failed: {e}"))
            })
        }
    }

    struct UiBridge;

    impl dingo_native::android_ipc::AndroidUiBridge for UiBridge {
        fn vpn_request(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
            call_static_bytes(VPN_CLIENT, "request", "([B)[B", payload)
        }

        fn android_update(&self, action: &str, server_url: &str) -> Result<String, String> {
            with_env(|env| {
                let action = env.new_string(action).map_err(|e| e.to_string())?;
                let server = env.new_string(server_url).map_err(|e| e.to_string())?;
                let action_obj = JObject::from(action);
                let server_obj = JObject::from(server);
                let value = env
                    .call_static_method(
                        APK_UPDATES_CLASS
                            .get()
                            .ok_or_else(|| "ApkUpdates class is not initialized.".to_owned())?,
                        "request",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                        &[JValue::Object(&action_obj), JValue::Object(&server_obj)],
                    )
                    .map_err(|e| format!("ApkUpdates.request failed: {e}"))?;
                let obj = value.l().map_err(|e| e.to_string())?;
                if obj.is_null() {
                    return Err("Android updater returned no response.".to_owned());
                }
                env.get_string(&JString::from(obj))
                    .map(|s| s.to_string_lossy().into_owned())
                    .map_err(|e| e.to_string())
            })
        }
    }

    impl HostBridge for JavaVpnHost {
        fn request(&self, req: &HostRequest) -> HostResponse {
            let runtime = match VPN_RUNTIME.get() {
                Some(runtime) => runtime,
                None => return HostResponse::error("Android VPN host bridge is not initialized."),
            };
            runtime.tunnel.request(req)
        }
    }

    pub fn init(
        mut env: JNIEnv<'_>,
        application: JObject<'_>,
        vpn_process: bool,
        version_name: JString<'_>,
        version_code: jint,
    ) -> Result<(), String> {
        // Set the version before any client can cache the process-wide User-Agent.
        let version_name = env.get_string(&version_name).map_err(|e| e.to_string())?;
        dingo_core::set_runtime_product_version(&version_name.to_string_lossy());
        dingo_core::set_runtime_product_build(&version_code.to_string());

        let vm = env.get_java_vm().map_err(|e| e.to_string())?;
        let _ = JVM.set(vm);
        let app = env
            .new_global_ref(&application)
            .map_err(|e| e.to_string())?;
        let _ = APP.set(app);
        // `find_class` must run on the Java thread that called this JNI entry point. Attached
        // Rust worker threads do not inherit the app class loader, which would make calls by
        // string name fail with ClassNotFoundException even though the classes are in the APK.
        let vpn_host = env.find_class(VPN_HOST).map_err(|e| e.to_string())?;
        let _ = VPN_HOST_CLASS.set(env.new_global_ref(vpn_host).map_err(|e| e.to_string())?);
        let vpn_client = env.find_class(VPN_CLIENT).map_err(|e| e.to_string())?;
        let _ = VPN_CLIENT_CLASS.set(env.new_global_ref(vpn_client).map_err(|e| e.to_string())?);
        let apk_updates = env.find_class(APK_UPDATES).map_err(|e| e.to_string())?;
        let _ = APK_UPDATES_CLASS.set(env.new_global_ref(apk_updates).map_err(|e| e.to_string())?);
        let keystore = env.find_class(KEYSTORE).map_err(|e| e.to_string())?;
        let _ = KEYSTORE_CLASS.set(env.new_global_ref(keystore).map_err(|e| e.to_string())?);
        init_platform_verifier(&env, application.as_raw());

        let package = with_env(|env| {
            let value = env
                .call_method(
                    APP.get().unwrap().as_obj(),
                    "getPackageName",
                    "()Ljava/lang/String;",
                    &[],
                )
                .map_err(|e| e.to_string())?;
            let obj = value.l().map_err(|e| e.to_string())?;
            env.get_string(&JString::from(obj))
                .map(|s| s.to_string_lossy().into_owned())
                .map_err(|e| e.to_string())
        })?;
        dingo_core::storage::set_runtime_bundle_id(&package);
        dingo_core::device_info::set_android_os_version("Android");

        if vpn_process {
            dingo_core::storage::register_android_keychain_backend(Arc::new(JavaKeychain));
            dingo_core::host::register_android_host_bridge(Arc::new(JavaVpnHost));
        } else {
            crate::nsh::register();
            dingo_native::android_ipc::register_android_ui_bridge(Arc::new(UiBridge));
        }
        Ok(())
    }

    fn runtime() -> Result<&'static VpnRuntime, String> {
        if let Some(runtime) = VPN_RUNTIME.get() {
            return Ok(runtime);
        }
        let data_dir = app_files_dir()?.join("dingo");
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Failed to create Android data directory: {e}"))?;
        Ok(VPN_RUNTIME.get_or_init(|| {
            let tunnel = AndroidTunnelManager::new(
                RealAndroidEngineFactory,
                Arc::new(JavaVpnHost),
                SystemClock,
                data_dir.clone(),
            );
            let manager = Arc::new(OperatorManager::new_default(Some(data_dir)));
            let observer = Arc::clone(&manager);
            tunnel.set_external_teardown_hook(Arc::new(move || observer.reconcile_host_state()));
            tunnel.start_watchdog();
            VpnRuntime { manager, tunnel }
        }))
    }

    pub fn request(payload: &[u8]) -> Vec<u8> {
        match runtime() {
            Ok(runtime) => dingo_native::handle_android_vpn_request(&runtime.manager, payload),
            Err(error) => serde_json::to_vec(&serde_json::json!({"kind":"error","error":error,"requestId":0,"errorKind":"internal"})).unwrap_or_default(),
        }
    }

    pub fn network_changed() {
        if let Some(runtime) = VPN_RUNTIME.get() {
            runtime.tunnel.network_changed();
        }
    }

    pub fn status() -> Vec<u8> {
        let value = VPN_RUNTIME
            .get()
            .map(|runtime| runtime.tunnel.notification_status())
            .unwrap_or_default();
        serde_json::to_vec(&value).unwrap_or_default()
    }

    fn app_files_dir() -> Result<PathBuf, String> {
        with_env(|env| {
            let value = env
                .call_method(
                    APP.get()
                        .ok_or_else(|| "Android application is not initialized.")?
                        .as_obj(),
                    "getFilesDir",
                    "()Ljava/io/File;",
                    &[],
                )
                .map_err(|e| e.to_string())?;
            let file = value.l().map_err(|e| e.to_string())?;
            let value = env
                .call_method(file, "getAbsolutePath", "()Ljava/lang/String;", &[])
                .map_err(|e| e.to_string())?;
            let path = value.l().map_err(|e| e.to_string())?;
            env.get_string(&JString::from(path))
                .map(|s| PathBuf::from(s.to_string_lossy().into_owned()))
                .map_err(|e| e.to_string())
        })
    }

    fn init_platform_verifier(env: &JNIEnv<'_>, application: jobject) {
        // `rustls-platform-verifier` 0.7 uses jni 0.22 while the NSH 0.10 JNI exports use
        // jni 0.21. Both wrappers point at the same JVM interface, so bridge the current
        // native frame through jni 0.22's unowned view without creating another attachment.
        let raw = env.get_native_interface() as *mut jni_verifier::sys::JNIEnv;
        // SAFETY: this pointer is the live JNI frame supplied by the JVM for this native call.
        let mut unowned = unsafe { jni_verifier::EnvUnowned::from_raw(raw) };
        let outcome = unowned.with_env(|verifier_env| {
            // SAFETY: `application` is the live local reference from the same JNI frame.
            let context =
                unsafe { jni_verifier::objects::JObject::from_raw(verifier_env, application) };
            rustls_platform_verifier::android::init_with_env(verifier_env, context)
        });
        let _ = outcome.into_outcome();
    }

    fn call_static_bytes(
        class: &str,
        method: &str,
        sig: &str,
        bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        with_env(|env| {
            let input = env
                .byte_array_from_slice(bytes)
                .map_err(|e| e.to_string())?;
            let input_obj = JObject::from(input);
            let class_ref = match class {
                VPN_CLIENT => VPN_CLIENT_CLASS
                    .get()
                    .ok_or_else(|| "VpnClient class is not initialized.".to_owned())?,
                APK_UPDATES => APK_UPDATES_CLASS
                    .get()
                    .ok_or_else(|| "ApkUpdates class is not initialized.".to_owned())?,
                _ => return Err(format!("Unsupported Android class: {class}")),
            };
            let value = env
                .call_static_method(class_ref, method, sig, &[JValue::Object(&input_obj)])
                .map_err(|e| format!("{class}.{method} failed: {e}"))?;
            let output = value.l().map_err(|e| e.to_string())?;
            if output.is_null() {
                return Err(format!("{class}.{method} returned no response."));
            }
            env.convert_byte_array(JByteArray::from(output))
                .map_err(|e| e.to_string())
        })
    }

    fn with_env<T>(
        f: impl for<'a> FnOnce(&mut JNIEnv<'a>) -> Result<T, String>,
    ) -> Result<T, String> {
        let vm = JVM
            .get()
            .ok_or_else(|| "Android JVM is not initialized.".to_owned())?;
        let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
        f(&mut env)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_net_xvv_dingo_Native_init(
        env: JNIEnv<'_>,
        _class: JClass,
        application: JObject<'_>,
        vpn_process: jboolean,
        version_name: JString<'_>,
        version_code: jint,
    ) {
        if let Err(error) = init(
            env,
            application,
            vpn_process != 0,
            version_name,
            version_code,
        ) {
            log::error!("Android native initialization failed: {error}");
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_net_xvv_dingo_Native_request(
        env: JNIEnv<'_>,
        _class: JClass,
        payload: JByteArray<'_>,
    ) -> jobject {
        let input = env.convert_byte_array(&payload).unwrap_or_default();
        let output = request(&input);
        env.byte_array_from_slice(&output)
            .map(|array| array.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_net_xvv_dingo_Native_refreshService(
        _env: JNIEnv<'_>,
        _class: JClass,
    ) {
        if let Some(runtime) = VPN_RUNTIME.get() {
            let _ = runtime.manager.handle_request(
                OperatorRequest::Service(ClientRequest::Status),
                RequestContext {
                    request_id: 0,
                    locale: Default::default(),
                },
            );
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_net_xvv_dingo_Native_networkChanged(
        _env: JNIEnv<'_>,
        _class: JClass,
    ) {
        network_changed();
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_net_xvv_dingo_Native_revoke(
        mut env: JNIEnv<'_>,
        _class: JClass,
        generation: jlong,
    ) {
        if let Some(runtime) = VPN_RUNTIME.get() {
            runtime.tunnel.handle_os_revoke(|| {
                VPN_HOST_CLASS.get().is_some_and(|class| {
                    env.call_static_method(class, "currentGeneration", "()J", &[])
                        .and_then(|value| value.j())
                        .is_ok_and(|current| current == generation)
                })
            });
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_net_xvv_dingo_Native_status(
        env: JNIEnv<'_>,
        _class: JClass,
    ) -> jobject {
        env.byte_array_from_slice(&status())
            .map(|array| array.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }
}

#[cfg(target_os = "android")]
pub use android::*;
