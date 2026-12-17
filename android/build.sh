#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_HOME:?set ANDROID_HOME to an Android SDK with platform 35 and build-tools 35.0.0}"
tools="$ANDROID_HOME/build-tools/35.0.0"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
mkdir -p build/classes build/dex
javac --release 11 -classpath "$jar" -d build/classes src/*.java
"$tools/d8" --lib "$jar" --min-api 29 --output build/dex build/classes/test/home/dnslab/*.class
javac --release 11 -classpath build/classes -d build/tests test/PacketTest.java
java -ea -cp build/classes:build/tests test.home.dnslab.PacketTest
"$tools/aapt2" compile --dir res -o build/res.zip
"$tools/aapt2" link build/res.zip -I "$jar" --manifest AndroidManifest.xml -o build/resources.apk
(cd build/dex && jar uf ../resources.apk classes.dex)
"$tools/zipalign" -f 4 build/resources.apk build/aligned.apk
if [[ ! -f build/debug.jks ]];then
 keytool -genkeypair -keystore build/debug.jks -storepass android -keypass android -alias lab -keyalg RSA -keysize 2048 -validity 365 -dname "CN=HomeShield Lab Debug"
fi
"$tools/apksigner" sign --ks build/debug.jks --ks-pass pass:android --out build/HomeShield-lab.apk build/aligned.apk
"$tools/apksigner" verify --verbose build/HomeShield-lab.apk
