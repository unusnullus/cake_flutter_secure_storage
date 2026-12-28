package com.it_nomads.fluttersecurestorage;

import android.os.Build;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;

import java.io.InputStream;
import java.io.OutputStream;
import java.security.AlgorithmParameters;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyStoreException;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.IntPredicate;

import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Android's Keystore for tests on the JVM, which can be told to fail. It fails as Android does: asking whether a key
 * exists answers "no", and asking for the key throws since Android 12 and answers "no" before.
 */
final class FakeKeystore {

    /** How many master keys were made. */
    static int made;
    static int askedWhetherThere;
    static final int FOREVER = Integer.MAX_VALUE;
    /** Everything the plugin has in it: the whole key store is silent. */
    private static boolean isSilent;
    private static IntPredicate silentAt;
    private static int questions;

    private static final Map<String, Integer> failures = new HashMap<>();
    private static final Map<String, Long> until = new HashMap<>();
    private static final Map<String, Integer> before = new HashMap<>();
    private static final Map<String, Object> keys = new HashMap<>();

    static void install() {
        made = 0;
        works();
        keys.clear();
        Security.removeProvider("AndroidKeyStore");
        Security.removeProvider("AndroidKeyStoreBCWorkaround");
        Security.addProvider(new Keys());
        Security.addProvider(new Ciphers());
    }

    /** The next [times] questions about a key fail. */
    static void fails(String alias, int times) {
        failures.put(alias, times);
    }

    /** Every question about a key fails for the next [milliseconds]. */
    static void failsFor(String alias, long milliseconds) {
        until.put(alias, SystemClock.elapsedRealtime() + milliseconds);
    }

    /** Only the question number [nth] about a key fails, counting from now. */
    static void failsAt(String alias, int nth) {
        before.put(alias, nth - 1);
        failures.put(alias, 1);
    }

    /** At some of the next questions, about whatever key. The first one is 1. */
    static void isSilentAt(IntPredicate question) {
        questions = 0;
        silentAt = question;
    }

    static void isSilent() {
        isSilent = true;
    }

    static void works() {
        isSilent = false;
        silentAt = null;
        failures.clear();
        before.clear();
        until.clear();
    }

    static Object key(String alias) {
        return keys.get(alias);
    }

    static void forget(String alias) {
        keys.remove(alias);
    }

    private static boolean failsNow(String alias) {
        if (silentAt != null && silentAt.test(++questions)) return true;
        if (isSilent) return true;
        final Long end = until.get(alias);
        if (end != null && SystemClock.elapsedRealtime() < end) return true;
        Integer skipped = before.get(alias);
        if (skipped != null && skipped > 0) {
            before.put(alias, skipped - 1);
            return false;
        }
        Integer left = failures.get(alias);
        if (left == null || left == 0) return false;
        if (left != FOREVER) failures.put(alias, left - 1);
        return true;
    }

    private static final class Keys extends Provider {
        Keys() {
            super("AndroidKeyStore", 1, "");
            put("KeyStore.AndroidKeyStore", Store.class.getName());
            put("KeyGenerator.AES", Aes.class.getName());
            put("KeyPairGenerator.RSA", Rsa.class.getName());
        }
    }

    private static final class Ciphers extends Provider {
        Ciphers() {
            super("AndroidKeyStoreBCWorkaround", 1, "");
            put("Cipher.RSA/ECB/PKCS1Padding", RsaCipher.class.getName());
        }
    }

    public static final class Store extends KeyStoreSpi {
        @Override
        public Key engineGetKey(String alias, char[] password) throws UnrecoverableKeyException {
            if (failsNow(alias)) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null;
                throw (UnrecoverableKeyException) new UnrecoverableKeyException("made-up").initCause(new KeyStoreException("made-up"));
            }
            Object key = keys.get(alias);
            return key instanceof KeyPair ? ((KeyPair) key).getPrivate() : (Key) key;
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            askedWhetherThere++;
            return !failsNow(alias) && keys.containsKey(alias);
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            final PublicKey publicKey = ((KeyPair) keys.get(alias)).getPublic();
            return new Certificate("fake") {
                @Override public byte[] getEncoded() { return new byte[0]; }
                @Override public void verify(PublicKey key) { }
                @Override public void verify(PublicKey key, String provider) { }
                @Override public String toString() { return "fake"; }
                @Override public PublicKey getPublicKey() { return publicKey; }
            };
        }

        @Override public void engineLoad(InputStream stream, char[] password) { }
        @Override public void engineStore(OutputStream stream, char[] password) { }
        @Override public Certificate[] engineGetCertificateChain(String alias) { return null; }
        @Override public Date engineGetCreationDate(String alias) { return null; }
        @Override public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) { }
        @Override public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) { }
        @Override public void engineSetCertificateEntry(String alias, Certificate certificate) { }
        @Override public void engineDeleteEntry(String alias) { keys.remove(alias); }
        @Override public Enumeration<String> engineAliases() { return Collections.enumeration(keys.keySet()); }
        @Override public int engineSize() { return keys.size(); }
        @Override public boolean engineIsKeyEntry(String alias) { return keys.containsKey(alias); }
        @Override public boolean engineIsCertificateEntry(String alias) { return false; }
        @Override public String engineGetCertificateAlias(Certificate certificate) { return null; }
    }

    public static final class Aes extends KeyGeneratorSpi {
        private String alias;

        @Override protected void engineInit(SecureRandom random) { }
        @Override protected void engineInit(int size, SecureRandom random) { }

        @Override
        protected void engineInit(AlgorithmParameterSpec spec, SecureRandom random) {
            alias = ((KeyGenParameterSpec) spec).getKeystoreAlias();
        }

        @Override
        protected SecretKey engineGenerateKey() {
            if (isSilent) throw new java.security.ProviderException("made-up");
            byte[] bytes = new byte[32];
            new SecureRandom().nextBytes(bytes);
            SecretKey key = new SecretKeySpec(bytes, "AES");
            made++;
            keys.put(alias, key);
            return key;
        }
    }

    public static final class Rsa extends KeyPairGeneratorSpi {
        private String alias;

        @Override public void initialize(int size, SecureRandom random) { }

        @Override
        public void initialize(AlgorithmParameterSpec spec, SecureRandom random) {
            alias = ((KeyGenParameterSpec) spec).getKeystoreAlias();
        }

        @Override
        public KeyPair generateKeyPair() {
            if (isSilent) throw new java.security.ProviderException("made-up");
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", "SunRsaSign");
                generator.initialize(1024);
                KeyPair pair = generator.generateKeyPair();
                keys.put(alias, pair);
                return pair;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    public static final class RsaCipher extends CipherSpi {
        private Cipher cipher;

        private void init(int mode, Key key) {
            try {
                cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", "SunJCE");
                cipher.init(mode, key);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override protected void engineInit(int mode, Key key, SecureRandom random) { init(mode, key); }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec spec, SecureRandom random) { init(mode, key); }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters parameters, SecureRandom random) { init(mode, key); }

        @Override
        protected byte[] engineWrap(Key key) throws java.security.InvalidKeyException, javax.crypto.IllegalBlockSizeException {
            return cipher.wrap(key);
        }

        @Override
        protected Key engineUnwrap(byte[] wrapped, String algorithm, int type)
                throws java.security.InvalidKeyException, java.security.NoSuchAlgorithmException {
            return cipher.unwrap(wrapped, algorithm, type);
        }

        @Override protected void engineSetMode(String mode) { }
        @Override protected void engineSetPadding(String padding) { }
        @Override protected int engineGetBlockSize() { return 0; }
        @Override protected int engineGetOutputSize(int length) { return 0; }
        @Override protected byte[] engineGetIV() { return null; }
        @Override protected AlgorithmParameters engineGetParameters() { return null; }
        @Override protected byte[] engineUpdate(byte[] input, int offset, int length) { return null; }
        @Override protected int engineUpdate(byte[] input, int offset, int length, byte[] output, int at) { return 0; }
        @Override protected byte[] engineDoFinal(byte[] input, int offset, int length) { return null; }
        @Override protected int engineDoFinal(byte[] input, int offset, int length, byte[] output, int at) { return 0; }
    }
}
