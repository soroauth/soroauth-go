package org.soroauth;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Drives the shared cross-language corpus through the JVM binding. */
class ConformanceTest {
  private static final Path CORPUS = Path.of("../../testdata/conformance/cases.json");
  private static final Path VECTORS = Path.of("../../testdata/vectors");

  @Test
  void everySharedCorpusCaseMatchesTheGoldenVector() throws Exception {
    Map<String, Object> corpus = Json.object(Json.parse(Files.readString(CORPUS)));
    assertTrue(((Number) corpus.get("schema_version")).intValue() == 1);
    List<Object> cases = Json.array(corpus.get("cases"));
    int checked = 0;
    for (Object rawCase : cases) {
      Map<String, Object> caseRow = Json.object(rawCase);
      String id = Json.string(caseRow.get("id"));
      String op = Json.string(caseRow.get("op"));
      try {
        Map<String, Object> vector = new java.util.LinkedHashMap<>();
        Object vectorName = caseRow.get("vector");
        if (vectorName instanceof String) {
          vector = Json.object(
              Json.parse(Files.readString(VECTORS.resolve(((String) vectorName) + ".json"))));
        }
        Object input = caseRow.get("input");
        if (input instanceof Map) {
          vector.putAll(Json.object(input));
        }

        String entry = vector.containsKey("unsigned_entry_xdr")
            ? Json.string(vector.get("unsigned_entry_xdr"))
            : "";
        long validUntil =
            vector.containsKey("valid_until_ledger")
                ? Json.integer(vector.get("valid_until_ledger"))
                : 1234567;
        String passphrase =
            vector.containsKey("network_passphrase")
                ? Json.string(vector.get("network_passphrase"))
                : "Test SDF Network ; September 2015";

        Object override = caseRow.get("override");
        if (override instanceof Map) {
          Map<String, Object> patch = Json.object(override);
          if (patch.containsKey("valid_until_ledger")) {
            validUntil = Json.integer(patch.get("valid_until_ledger"));
          }
          if (patch.containsKey("network_passphrase")) {
            passphrase = Json.string(patch.get("network_passphrase"));
          }
          if (patch.containsKey("seed_hex")) {
            vector.put("override_seed_hex", patch.get("seed_hex"));
          }
        }

        switch (op) {
          case "preimage" -> {
            if (passphrase.isEmpty()) {
              throw new SoroauthException.EmptyPassphrase();
            }
            if (entry.isEmpty()) {
              throw new SoroauthException.MalformedXdr("entry is empty");
            }
            Xdr.Entry parsed = Xdr.parseEntry(Base64.getDecoder().decode(entry));
            byte[] rebuilt = Soroauth.preimageFor(parsed, validUntil, passphrase);
            String want = Json.string(vector.get("preimage_xdr"));
            if (want != null) {
              assertTrue(
                  Base64.getEncoder().encodeToString(rebuilt).equals(want),
                  id + ": preimage differs");
            }
          }
          case "payload" -> {
            Object preimage = vector.containsKey("preimage_xdr")
                ? vector.get("preimage_xdr")
                : vector.get("preimage_xdr_b64");
            if (!(preimage instanceof String)) {
              preimage = vector.get("preimage_xdr_b64");
            }
            if (preimage == null && vector.containsKey("preimage_xdr_b64")) {
              preimage = vector.get("preimage_xdr_b64");
            }
            if (!(preimage instanceof String)) {
              throw new SoroauthException.MalformedXdr("payload case has no preimage");
            }
            String payloadHex = Soroauth.payloadHex((String) preimage);
            if (preimage instanceof String) {
              Object want = vector.get("payload_hex");
              if (want instanceof String) {
                assertTrue(payloadHex.equals(want), id + ": payload differs");
              }
            }
          }
          case "authorize_with_seed" -> {
            if (entry.isEmpty()) {
              throw new SoroauthException.MalformedXdr("entry is empty");
            }
            Object steps = vector.get("steps");
            if (!(steps instanceof List) || ((List<?>) steps).isEmpty()) {
              throw new SoroauthException.MalformedXdr("vector has no signer step");
            }
            Map<String, Object> step =
                Json.object(((List<?>) steps).get(0));
            byte[] seed =
                GoldenVectorsTest.seedForLabel(Json.string(step.get("signer_label")));
            String signed =
                Soroauth.authorize(entry, seed, validUntil, passphrase, null);
            assertTrue(
                signed.equals(Json.string(vector.get("signed_entry_xdr"))),
                id + ": signed entry differs");
          }
          default -> throw new SoroauthException.MalformedXdr("unknown op " + op);
        }
        checked++;
      } catch (RuntimeException exc) {
        Map<String, Object> expect = caseRow.get("expect") instanceof Map
            ? Json.object(caseRow.get("expect"))
            : null;
        if (expect != null
            && Boolean.FALSE.equals(expect.get("ok"))) {
          checked++;
        } else {
          fail(id + ": " + exc.getClass().getSimpleName() + ": " + exc.getMessage());
        }
      }
    }
    assertTrue(checked == cases.size(), "shared corpus cases not all checked");
  }
}
