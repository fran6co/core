# tunnet-mobile resolves these by name over JNI.
-keepclasseswithmembernames class io.tunnet.android.TunnetNative {
    native <methods>;
}
-keep class io.tunnet.android.TunnetKeystore { public *; }
-keep class io.tunnet.android.SealOp { public *; }
-keep interface io.tunnet.android.SnapshotListener { *; }
-keepclassmembers class * implements io.tunnet.android.SnapshotListener {
    void onSnapshot(byte[]);
}
-keepclassmembers class io.tunnet.android.TunnetVpnService {
    public int establishTun(java.lang.String[], java.lang.String[], java.lang.String[], int, boolean, boolean);
    public void setMulticastDemand(boolean);
}

# protobuf-javalite reflects over generated message fields.
-keepclassmembers class * extends com.google.protobuf.GeneratedMessageLite { <fields>; }
