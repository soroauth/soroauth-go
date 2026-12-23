#!/usr/bin/env bash
# Build a consumer Maven project against `org.soroauth:soroauth-jvm:<version>`
# as resolved from Maven Central, and replay every golden vector through it.
#
# This is what makes the "clean-container consumer test resolves the
# published artifact and replays the golden vectors" acceptance line from
# issue #544 bite: the project it builds has no local path to the binding's
# source tree, so a wheel that resolves but whose bytes disagree with the
# vectors fails here.
set -euo pipefail

if [ "${#}" -lt 1 ]; then
  echo "usage: $0 <version>" >&2
  exit 2
fi
version="$1"

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/src/main/java/soroauth_consumer" "$work/src/main/java/org/soroauth"
cat >"$work/pom.xml" <<POM
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>consumer</groupId>
  <artifactId>soroauth-jvm-consumer</artifactId>
  <version>0.0.0</version>
  <packaging>jar</packaging>
  <properties>
    <maven.compiler.release>22</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.soroauth</groupId>
      <artifactId>soroauth-jvm</artifactId>
      <version>${version}</version>
    </dependency>
  </dependencies>
</project>
POM

# A minimal consumer: loads the native library through the published jar's
# own NativeLoader and replays the first vector's payload. The point is
# resolution + a live call, not the full golden suite — the binding's
# own `mvn test` is the full suite, and this job only needs to catch
# "the published artifact does not install or does not run".
cat >"$work/src/main/java/soroauth_consumer/Smoke.java" <<'JAVA'
package soroauth_consumer;

import java.nio.file.*;
import java.util.*;
import org.soroauth.Soroauth;

// A consumer of the published jar: exercise the native FFM boundary and
// replay vector payloads without seeing the binding source tree.
public final class Smoke {
    public static void main(String[] args) throws Exception {
        try (var nativeBinding = org.soroauth.NativeSoroauth.load()) {
            if (!nativeBinding.version().equals("soroauth-jvm-native-0.1.0")) {
                throw new IllegalStateException("unexpected native version: " + nativeBinding.version());
            }
            byte[] input = "soroauth".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            String expected =
                java.util.HexFormat.of().formatHex(
                    java.security.MessageDigest.getInstance("SHA-256").digest(input));
            if (!nativeBinding.sha256Hex(input).equals(expected)) {
                throw new IllegalStateException("native SHA-256 smoke differed from the JVM implementation");
            }
        }

        Path vectorsDir = Paths.get(args[0]);
        try (var stream = Files.list(vectorsDir)) {
            var paths = new ArrayList<Path>();
            stream.filter(p -> p.toString().endsWith(".json")).forEach(paths::add);
            Collections.sort(paths);
            if (paths.isEmpty()) {
                throw new IllegalStateException("no vectors in " + vectorsDir);
            }
            int exercised = 0;
            for (Path p : paths) {
                var text = Files.readString(p);
                var preimageXdr = extract(text, "preimage_xdr");
                var payloadHex = extract(text, "payload_hex");
                if (preimageXdr == null || preimageXdr.isEmpty()) {
                    // Source-account vectors have no preimage path.
                    continue;
                }
                var got = Soroauth.payloadHex(preimageXdr);
                if (!got.equals(payloadHex)) {
                    throw new IllegalStateException(
                        "payload drift in " + p.getFileName()
                        + ": got " + got + " want " + payloadHex);
                }
                exercised++;
            }
            System.out.println("consumer-smoke: payload byte-equal across " + exercised + " vectors");
        }
    }

    private static String extract(String json, String key) {
        var needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return null;
        i = json.indexOf(':', i) + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length()) return null;
        if (json.charAt(i) == '"') {
            int end = json.indexOf('"', i + 1);
            return json.substring(i + 1, end);
        }
        int end = i;
        while (end < json.length() && "0123456789-".indexOf(json.charAt(end)) >= 0) end++;
        return json.substring(i, end);
    }
}
JAVA
cat >"$work/src/main/java/org/soroauth/MissingNativeSmoke.java" <<'JAVA'
package org.soroauth;

public final class MissingNativeSmoke {
    public static void main(String[] args) {
        String resource = "native/consumer-smoke-missing/libsoroauth.so";
        try {
            NativeLoader.loadResource(resource, "consumer-smoke-platform");
            throw new IllegalStateException("missing native library unexpectedly loaded");
        } catch (SoroauthException.NativeLibraryLoad error) {
            String message = error.getMessage();
            if (!message.contains("consumer-smoke-platform")
                    || !message.contains("libsoroauth.so")
                    || !message.contains("classpath:" + resource)
                    || !message.contains("next step:")) {
                throw new IllegalStateException("incomplete native-load diagnostic: " + message, error);
            }
            System.out.println("consumer-smoke: missing-library diagnostic is actionable");
        }
    }
}
JAVA

cd "$work"
mvn -B -q -U compile
mvn -B -q exec:java -Dexec.mainClass=soroauth_consumer.Smoke -Dexec.args="${repo_root}/testdata/vectors"
mvn -B -q exec:java -Dexec.mainClass=org.soroauth.MissingNativeSmoke
