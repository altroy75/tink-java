package com.google.crypto.tink.integration.jks;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KmsClient;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * A {@link KmsClient} that supports keys stored in a JKS keystore.
 *
 * <p>Key URIs must be in the following format: {@code
 * jks://<path-to-keystore>?alias=<key-alias>&credentialPath=<path-to-credentials>}.
 *
 * <p>The credential file is a text file with two lines: the first line is the keystore password,
 * and the second line is the key password.
 */
public final class JksKmsClient implements KmsClient {
  public static final String PREFIX = "jks://";

  @Override
  public boolean doesSupport(String keyUri) {
    return keyUri.toLowerCase(Locale.US).startsWith(PREFIX);
  }

  @Override
  public KmsClient withCredentials(String credentialPath) throws GeneralSecurityException {
    throw new UnsupportedOperationException(
        "JksKmsClient does not support withCredentials. The credential path must be embedded in the key URI.");
  }

  @Override
  public KmsClient withDefaultCredentials() throws GeneralSecurityException {
    throw new UnsupportedOperationException(
        "JksKmsClient does not support withDefaultCredentials. The credential path must be embedded in the key URI.");
  }

  @Override
  public Aead getAead(String keyUri) throws GeneralSecurityException {
    if (!doesSupport(keyUri)) {
      throw new GeneralSecurityException("Unsupported key URI");
    }

    try {
      URI uri = new URI(keyUri);
      String keystorePath = uri.getPath();
      Map<String, String> queryParams = parseQuery(uri.getQuery());
      String keyAlias = queryParams.get("alias");
      String credentialPath = queryParams.get("credentialPath");

      if (keystorePath == null
          || keystorePath.isEmpty()
          || keyAlias == null
          || credentialPath == null) {
        throw new GeneralSecurityException("Invalid key URI");
      }

      // Read credentials from the credential path.
      String[] passwords =
          new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(credentialPath)))
              .split(":");
      char[] keystorePassword = passwords[0].toCharArray();
      char[] keyPassword = passwords[1].toCharArray();

      // Load the keystore.
      KeyStore keyStore = KeyStore.getInstance("JKS");
      try (FileInputStream fis = new FileInputStream(keystorePath)) {
        keyStore.load(fis, keystorePassword);
      }

      // Get the key.
      Key key = keyStore.getKey(keyAlias, keyPassword);
      if (key == null) {
        throw new GeneralSecurityException("Key not found in keystore: " + keyAlias);
      }

      return new JksAead(key);
    } catch (URISyntaxException | IOException e) {
      throw new GeneralSecurityException("Failed to load key from JKS keystore", e);
    }
  }

  private static Map<String, String> parseQuery(String query) {
    Map<String, String> queryPairs = new HashMap<>();
    if (query == null) {
      return queryPairs;
    }
    String[] pairs = query.split("&");
    for (String pair : pairs) {
      int idx = pair.indexOf("=");
      queryPairs.put(pair.substring(0, idx), pair.substring(idx + 1));
    }
    return queryPairs;
  }
}
