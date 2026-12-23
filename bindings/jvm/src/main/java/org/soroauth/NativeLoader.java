package org.soroauth;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Selects and loads the bundled native library for this platform.
 *
 * <p>Libraries ship inside the jar under {@code native/<os>-<arch>/}:
 * {@code libsoroauth.so} on Linux, {@code libsoroauth.dylib} on macOS, one
 * directory per supported pair. The selection is a pure function of the OS
 * name and architecture ({@link #resourcePath}), tested without any binary
 * present; loading extracts the resource to a temporary file and loads it
 * from there, because a library cannot be loaded from inside a jar.
 *
 * <p>The native surface is intentionally tiny until the C ABI issue lands
 * (see the README): version and SHA-256 passthrough, enough to prove the
 * bundling and selection work. The published artifact's signing path is
 * pure JVM and needs no native library at all.
 */
public final class NativeLoader {
  private NativeLoader() {}

  /**
   * The classpath resource for an OS/architecture pair, or null when the
   * pair is not supported. Accepts the {@code os.name} and
   * {@code os.arch} spellings callers actually see.
   */
  public static String resourcePath(String osName, String arch) {
    String os = osName.toLowerCase(Locale.ROOT);
    String cpu = arch.toLowerCase(Locale.ROOT);
    String platform;
    if (os.contains("linux")) {
      platform = "linux";
    } else if (os.contains("mac") || os.contains("darwin")) {
      platform = "macos";
    } else {
      return null;
    }
    String instruction;
    if (cpu.equals("amd64") || cpu.equals("x86_64")) {
      instruction = "x86_64";
    } else if (cpu.equals("aarch64") || cpu.equals("arm64")) {
      instruction = "aarch64";
    } else {
      return null;
    }
    String file = platform.equals("linux") ? "libsoroauth.so" : "libsoroauth.dylib";
    return "native/" + platform + "-" + instruction + "/" + file;
  }

  /** The resource for this JVM's own platform, or null when unsupported. */
  public static String currentResourcePath() {
    return resourcePath(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
  }

  /**
   * Extracts the current platform's library from the jar and loads it.
   * A missing resource or a load failure is a fault, not a refusal.
   */
  public static void loadBundled() {
    String osName = System.getProperty("os.name", "");
    String arch = System.getProperty("os.arch", "");
    String resource = resourcePath(osName, arch);
    String platform = platformName(osName, arch, resource);
    if (resource == null) {
      throw new SoroauthException.NativeLibraryLoad(
          platform,
          "libsoroauth.so or libsoroauth.dylib",
          List.of(),
          "Use Linux or macOS on x86_64 or aarch64, where the artifact includes a native binary.");
    }
    loadResource(resource, platform);
  }

  static void loadResource(String resource, String platform) {
    String libraryName = resource.substring(resource.lastIndexOf('/') + 1);
    List<String> searchedPaths = new ArrayList<>();
    searchedPaths.add("classpath:" + resource);
    try (InputStream in = NativeLoader.class.getClassLoader().getResourceAsStream(resource)) {
      if (in == null) {
        throw new SoroauthException.NativeLibraryLoad(
            platform,
            libraryName,
            searchedPaths,
            "Rebuild or reinstall soroauth-jvm with the native library at the reported classpath path.");
      }
      Path temp = Files.createTempFile("libsoroauth", resource.endsWith(".so") ? ".so" : ".dylib");
      searchedPaths.add(temp.toAbsolutePath().toString());
      temp.toFile().deleteOnExit();
      Files.copy(in, temp, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
      System.load(temp.toAbsolutePath().toString());
    } catch (IOException | SecurityException | UnsatisfiedLinkError e) {
      throw new SoroauthException.NativeLibraryLoad(
          platform,
          libraryName,
          searchedPaths,
          "Check that the packaged native binary matches this platform and its system dependencies are installed; rebuild or reinstall soroauth-jvm if needed.",
          e);
    }
  }

  private static String platformName(String osName, String arch, String resource) {
    if (resource != null) {
      return resource.split("/")[1];
    }
    return "unsupported (" + osName.toLowerCase(Locale.ROOT) + "/" + arch.toLowerCase(Locale.ROOT) + ")";
  }
}
