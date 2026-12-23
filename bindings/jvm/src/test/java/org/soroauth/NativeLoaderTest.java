package org.soroauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The native-library selection mechanism, without any binary present. */
class NativeLoaderTest {
  @org.junit.jupiter.api.Test
  void selectsLinuxAndMacPairs() {
    assertEquals(
        "native/linux-x86_64/libsoroauth.so", NativeLoader.resourcePath("Linux", "amd64"));
    assertEquals(
        "native/linux-aarch64/libsoroauth.so", NativeLoader.resourcePath("Linux", "aarch64"));
    assertEquals(
        "native/macos-x86_64/libsoroauth.dylib", NativeLoader.resourcePath("Mac OS X", "x86_64"));
    assertEquals(
        "native/macos-aarch64/libsoroauth.dylib", NativeLoader.resourcePath("Mac OS X", "aarch64"));
    assertEquals(
        "native/macos-aarch64/libsoroauth.dylib", NativeLoader.resourcePath("Darwin", "arm64"));
  }

  @org.junit.jupiter.api.Test
  void refusesUnknownPlatforms() {
    assertNull(NativeLoader.resourcePath("Windows 11", "amd64"));
    assertNull(NativeLoader.resourcePath("Linux", "riscv64"));
  }

  @org.junit.jupiter.api.Test
  void absentNativeLibraryReportsPlatformNameAndEverySearchPath() {
    String resource = "native/absent-test/libsoroauth.so";
    SoroauthException.NativeLibraryLoad error =
        assertThrows(
            SoroauthException.NativeLibraryLoad.class,
            () -> NativeLoader.loadResource(resource, "test-platform"));

    assertEquals(
        "unable to load native library for platform test-platform"
            + "; expected library: libsoroauth.so"
            + "; paths searched: [classpath:" + resource + "]"
            + "; next step: Rebuild or reinstall soroauth-jvm with the native library at the reported classpath path.",
        error.getMessage());
    assertEquals(SoroauthException.Kind.FAULT, error.kind());
  }
}
