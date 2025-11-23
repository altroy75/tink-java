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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.crypto.tink.Aead;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.Provider;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class Pkcs11KmsClientTest {

  @Test
  public void doesSupport() {
    Pkcs11KmsClient client = new Pkcs11KmsClient();
    assertTrue(client.doesSupport("pkcs11://some/path?slot=0&alias=key"));
  }

  // We cannot easily test getAead logic that relies on SunPKCS11 instantiation and native libraries.
  // We would need to mock Class.forName and Constructor which is hard.
  // However, we can test Pkcs11Aead if we mock the KeyStore.

  @Test
  public void pkcs11Aead_encryptDecrypt() throws Exception {
    KeyStore mockKeyStore = mock(KeyStore.class);
    String alias = "mykey";

    // Generate a real key to use with the default provider for testing purposes
    // In reality, the key comes from PKCS11 provider, but for unit test logic flow,
    // we use a real key and the default provider (or a specific one if we could mock it fully).
    // Problem: Pkcs11Aead uses keyStore.getProvider() to get the Cipher.

    KeyGenerator keyGen = KeyGenerator.getInstance("AES");
    keyGen.init(256);
    SecretKey key = keyGen.generateKey();

    when(mockKeyStore.getKey(alias, null)).thenReturn(key);
    // Return null provider to force fallback to standard providers?
    // Or return a valid provider.
    // Cipher.getInstance(algo, provider) throws if provider is null.
    // So we must return a provider.
    Provider defaultProvider = Security.getProvider("SunJCE"); // or first available
    when(mockKeyStore.getProvider()).thenReturn(defaultProvider);

    Pkcs11Aead aead = new Pkcs11Aead(mockKeyStore, alias);

    byte[] plaintext = "hello world".getBytes();
    byte[] aad = "associated data".getBytes();

    byte[] ciphertext = aead.encrypt(plaintext, aad);
    byte[] decrypted = aead.decrypt(ciphertext, aad);

    assertArrayEquals(plaintext, decrypted);
  }

  @Test
  public void pkcs11Aead_encryptDecrypt_noAad() throws Exception {
    KeyStore mockKeyStore = mock(KeyStore.class);
    String alias = "mykey";

    KeyGenerator keyGen = KeyGenerator.getInstance("AES");
    keyGen.init(256);
    SecretKey key = keyGen.generateKey();

    when(mockKeyStore.getKey(alias, null)).thenReturn(key);
    Provider defaultProvider = Security.getProvider("SunJCE");
    when(mockKeyStore.getProvider()).thenReturn(defaultProvider);

    Pkcs11Aead aead = new Pkcs11Aead(mockKeyStore, alias);

    byte[] plaintext = "hello world".getBytes();
    byte[] aad = null;

    byte[] ciphertext = aead.encrypt(plaintext, aad);
    byte[] decrypted = aead.decrypt(ciphertext, aad);

    assertArrayEquals(plaintext, decrypted);
  }
}
