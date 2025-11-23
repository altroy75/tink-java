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
import com.google.crypto.tink.KmsClient;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.util.Locale;

/**
 * An implementation of {@link KmsClient} for PKCS#11.
 *
 * @since 1.0.0
 */
public final class Pkcs11KmsClient implements KmsClient {
  public static final String PREFIX = "pkcs11://";

  public Pkcs11KmsClient() {}

  @Override
  public boolean doesSupport(String keyUri) {
    return keyUri.toLowerCase(Locale.US).startsWith(PREFIX);
  }

  @Override
  public KmsClient withCredentials(String credentialPath) throws GeneralSecurityException {
    return this;
  }

  @Override
  public KmsClient withDefaultCredentials() throws GeneralSecurityException {
    return this;
  }

  @Override
  public Aead getAead(String keyUri) throws GeneralSecurityException {
    if (!doesSupport(keyUri)) {
      throw new GeneralSecurityException("Uri not supported: " + keyUri);
    }

    String uri = keyUri.substring(PREFIX.length());
    String libraryPath;
    int slotId = 0;
    String alias = null;

    int questionMarkIndex = uri.indexOf('?');
    if (questionMarkIndex == -1) {
       libraryPath = uri;
    } else {
       libraryPath = uri.substring(0, questionMarkIndex);
       String query = uri.substring(questionMarkIndex + 1);
       for (String param : query.split("&")) {
         String[] pair = param.split("=");
         if (pair.length == 2) {
           if (pair[0].equals("slot")) {
             try {
               slotId = Integer.parseInt(pair[1]);
             } catch (NumberFormatException e) {
               throw new GeneralSecurityException("Invalid slot ID", e);
             }
           } else if (pair[0].equals("alias")) {
             alias = pair[1];
           }
         }
       }
    }

    if (alias == null) {
        throw new GeneralSecurityException("alias parameter is missing in URI");
    }

    // Configure Provider using standard API (Java 9+)
    // We create a temporary config file for SunPKCS11
    File configFile = null;
    Provider provider = null;
    try {
        configFile = File.createTempFile("pkcs11-", ".cfg");
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(configFile))) {
            writer.write("name=Pkcs11Config");
            writer.newLine();
            writer.write("library=" + libraryPath);
            writer.newLine();
            writer.write("slot=" + slotId);
            writer.newLine();
        }

        Provider prototype = Security.getProvider("SunPKCS11");
        if (prototype == null) {
             throw new GeneralSecurityException("SunPKCS11 provider is not available");
        }

        // configure() returns a new provider instance
        provider = prototype.configure(configFile.getAbsolutePath());
    } catch (IOException e) {
        throw new GeneralSecurityException("Failed to configure SunPKCS11 provider", e);
    } finally {
        if (configFile != null) {
            // We can delete the file after configuration is loaded
            configFile.delete();
        }
    }

    try {
        KeyStore ks = KeyStore.getInstance("PKCS11", provider);
        ks.load(null, null);
        return new Pkcs11Aead(ks, alias);
    } catch (Exception e) {
        throw new GeneralSecurityException("Failed to initialize PKCS11 KeyStore", e);
    }
  }
}
