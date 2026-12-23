#!/usr/bin/env bash
# JVM: package the jar with its native library, then compile and run a program
# that has only the jar on its classpath.
set -euo pipefail

cd "$REPO/bindings/jvm"
sh native/build.sh
mvn -B -q -DskipTests package

vector="$REPO/testdata/vectors/v2_single_testnet.json"
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$vector" "$1"; }

cat >"$SCRATCH/Consumer.java" <<'EOF'
import org.soroauth.NativeSoroauth;
import org.soroauth.Soroauth;

public class Consumer {
  public static void main(String[] args) throws Exception {
    // Fails if the jar does not carry the native library it needs.
    NativeSoroauth.load().close();
    String got = Soroauth.payloadHex(args[0]);
    if (!got.equals(args[1])) {
      throw new AssertionError("payload mismatch: " + got);
    }
  }
}
EOF

jar="$(ls "$REPO"/bindings/jvm/target/soroauth-jvm-*.jar | grep -Ev 'sources|javadoc' | head -n 1)"
javac -cp "$jar" -d "$SCRATCH" "$SCRATCH/Consumer.java"
java --enable-native-access=ALL-UNNAMED -cp "$jar:$SCRATCH" Consumer \
  "$(field preimage_xdr)" "$(field payload_hex)"
echo "jvm: payload matches the golden vector"
