package com.google.crypto.tink.integration.jks;

import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KmsClient;
import com.google.crypto.tink.KmsClients;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import javax.crypto.KeyGenerator;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class JksKmsClientTest {
  private static final String KEYSTORE_PATH = "test_keystore.jks";
  private static final String KEYSTORE_PASSWORD = "keystorepassword";
  private static final String KEY_ALIAS = "testkey";
  private static final String KEY_PASSWORD = "keypassword";
  private static final String CREDENTIAL_PATH = "credentials.txt";

  private String keyUri;

  @Before
  public void setUp() throws Exception {
    // Create a new JKS keystore for testing.
    KeyStore keyStore = KeyStore.getInstance("JKS");
    keyStore.load(null, null);

    // Generate a new AES key and store it in the keystore.
    KeyGenerator keyGen = KeyGenerator.getInstance("AES");
    keyGen.init(256);
    javax.crypto.SecretKey secretKey = keyGen.generateKey();
    KeyStore.SecretKeyEntry secretKeyEntry = new KeyStore.SecretKeyEntry(secretKey);
    KeyStore.ProtectionParameter protectionParameter =
        new KeyStore.PasswordProtection(KEY_PASSWORD.toCharArray());
    keyStore.setEntry(KEY_ALIAS, secretKeyEntry, protectionParameter);

    // Write the keystore to a file.
    try (FileOutputStream fos = new FileOutputStream(KEYSTORE_PATH)) {
      keyStore.store(fos, KEYSTORE_PASSWORD.toCharArray());
    }

    // Create the credentials file.
    String credentials = KEYSTORE_PASSWORD + ":" + KEY_PASSWORD;
    Files.write(new File(CREDENTIAL_PATH).toPath(), credentials.getBytes());

    keyUri =
        "jks://"
            + KEYSTORE_PATH
            + "?alias="
            + KEY_ALIAS
            + "&credentialPath="
            + CREDENTIAL_PATH;
  }

  @Test
  public void testGetAead() throws Exception {
    KmsClient client = new JksKmsClient();
    KmsClients.add(client);

    Aead aead = KmsClients.get(keyUri);

    byte[] plaintext = "test plaintext".getBytes();
    byte[] associatedData = "test associated data".getBytes();

    byte[] ciphertext = aead.encrypt(plaintext, associatedData);
    byte[] decrypted = aead.decrypt(ciphertext, associatedData);

    assertTrue(java.util.Arrays.equals(plaintext, decrypted));
  }

  @Test
  public void testDoesSupport() {
    KmsClient client = new JksKmsClient();
    assertTrue(client.doesSupport(keyUri));
  }

  @Test
  public void testGetAead_unsupportedKeyUri_throws() {
    KmsClient client = new JksKmsClient();
    assertThrows(
        java.security.GeneralSecurityException.class,
        () -> client.getAead("unsupported://key-uri"));
  }

  @Test
  public void testWithCredentials_throws() {
    KmsClient client = new JksKmsClient();
    assertThrows(
        UnsupportedOperationException.class,
        () -> client.withCredentials("some-path"));
  }
}
