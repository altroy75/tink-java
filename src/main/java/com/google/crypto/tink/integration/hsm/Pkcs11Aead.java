// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

package com.google.crypto.tink.integration.hsm;

import com.google.crypto.tink.Aead;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/**
 * An {@link Aead} backed by a key in an HSM via PKCS#11.
 */
public final class Pkcs11Aead implements Aead {
  private static final int IV_SIZE_IN_BYTES = 12;
  private static final int TAG_SIZE_IN_BITS = 128;

  private final KeyStore keyStore;
  private final String keyAlias;

  public Pkcs11Aead(KeyStore keyStore, String keyAlias) {
    this.keyStore = keyStore;
    this.keyAlias = keyAlias;
  }

  @Override
  public byte[] encrypt(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
    Key key = keyStore.getKey(keyAlias, null);
    if (key == null) {
      throw new GeneralSecurityException("Key not found: " + keyAlias);
    }

    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", keyStore.getProvider());
    cipher.init(Cipher.ENCRYPT_MODE, key);
    if (associatedData != null && associatedData.length > 0) {
      cipher.updateAAD(associatedData);
    }
    byte[] ciphertext = cipher.doFinal(plaintext);
    byte[] iv = cipher.getIV();

    if (iv.length != IV_SIZE_IN_BYTES) {
      throw new GeneralSecurityException("Unexpected IV length: " + iv.length);
    }

    byte[] result = new byte[iv.length + ciphertext.length];
    System.arraycopy(iv, 0, result, 0, iv.length);
    System.arraycopy(ciphertext, 0, result, iv.length, ciphertext.length);
    return result;
  }

  @Override
  public byte[] decrypt(byte[] ciphertext, byte[] associatedData) throws GeneralSecurityException {
    if (ciphertext.length < IV_SIZE_IN_BYTES) {
      throw new GeneralSecurityException("Ciphertext too short");
    }
    byte[] iv = Arrays.copyOfRange(ciphertext, 0, IV_SIZE_IN_BYTES);
    byte[] actualCiphertext = Arrays.copyOfRange(ciphertext, IV_SIZE_IN_BYTES, ciphertext.length);

    Key key = keyStore.getKey(keyAlias, null);
    if (key == null) {
      throw new GeneralSecurityException("Key not found: " + keyAlias);
    }

    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", keyStore.getProvider());
    GCMParameterSpec params = new GCMParameterSpec(TAG_SIZE_IN_BITS, iv);
    cipher.init(Cipher.DECRYPT_MODE, key, params);
    if (associatedData != null && associatedData.length > 0) {
      cipher.updateAAD(associatedData);
    }
    return cipher.doFinal(actualCiphertext);
  }
}
