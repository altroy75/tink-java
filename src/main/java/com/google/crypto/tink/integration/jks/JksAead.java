package com.google.crypto.tink.integration.jks;

import com.google.crypto.tink.Aead;
import java.io.FileInputStream;
import java.security.Key;
import java.security.KeyStore;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.nio.ByteBuffer;

/**
 * A {@link Aead} implementation that uses a key from a JKS keystore for encryption and
 * decryption.
 */
public final class JksAead implements Aead {
  private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
  private static final int TAG_SIZE_BITS = 128;
  private static final int IV_SIZE_BYTES = 12;

  private final Key kek;

  public JksAead(Key kek) {
    this.kek = kek;
  }

  @Override
  public byte[] encrypt(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
    // Generate a new IV for each encryption.
    byte[] iv = new byte[IV_SIZE_BYTES];
    java.security.SecureRandom.getInstanceStrong().nextBytes(iv);

    Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
    GCMParameterSpec spec = new GCMParameterSpec(TAG_SIZE_BITS, iv);
    cipher.init(Cipher.ENCRYPT_MODE, kek, spec);
    if (associatedData != null) {
      cipher.updateAAD(associatedData);
    }
    byte[] ciphertext = cipher.doFinal(plaintext);

    // Prepend the IV to the ciphertext.
    return ByteBuffer.allocate(iv.length + ciphertext.length)
        .put(iv)
        .put(ciphertext)
        .array();
  }

  @Override
  public byte[] decrypt(byte[] ciphertext, byte[] associatedData) throws GeneralSecurityException {
    if (ciphertext.length < IV_SIZE_BYTES) {
      throw new GeneralSecurityException("Ciphertext too short");
    }

    // Extract the IV from the beginning of the ciphertext.
    byte[] iv = Arrays.copyOfRange(ciphertext, 0, IV_SIZE_BYTES);
    byte[] actualCiphertext = Arrays.copyOfRange(ciphertext, IV_SIZE_BYTES, ciphertext.length);

    Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
    GCMParameterSpec spec = new GCMParameterSpec(TAG_SIZE_BITS, iv);
    cipher.init(Cipher.DECRYPT_MODE, kek, spec);
    if (associatedData != null) {
      cipher.updateAAD(associatedData);
    }
    return cipher.doFinal(actualCiphertext);
  }
}
