# NSH's Java runtime is reached from Rust through JNI by name (Native.*, Mounter, NshView callbacks, ...).
-keep class com.longbridge.nsh.** { *; }
-keep class org.rustls.platformverifier.** { *; }

# Dingo's Kotlin is reached from Rust (JNI) and from the framework by name: Native, vpn.*, update.*, storage.*, tile.*.
-keep class net.xvv.dingo.** { *; }

-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
