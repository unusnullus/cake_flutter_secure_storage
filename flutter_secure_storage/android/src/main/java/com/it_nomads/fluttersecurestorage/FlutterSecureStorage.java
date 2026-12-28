package com.it_nomads.fluttersecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.RequiresApi;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;

import com.it_nomads.fluttersecurestorage.ciphers.StorageCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Map;

public class FlutterSecureStorage {

    private final String TAG = "SecureStorageAndroid";
    private final Charset charset;
    private final Context applicationContext;
    protected String ELEMENT_PREFERENCES_KEY_PREFIX = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg";
    protected Map<String, Object> options;
    private String SHARED_PREFERENCES_NAME = "FlutterSecureStorage";
    private SharedPreferences preferences;
    private StorageCipher storageCipher;
    private StorageCipherFactory storageCipherFactory;
    private Boolean failedToUseEncryptedSharedPreferences = false;

    public FlutterSecureStorage(Context context) {
        applicationContext = context.getApplicationContext();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT) {
            charset = StandardCharsets.UTF_8;
        } else {
            //noinspection CharsetObjectCanBeUsed
            charset = Charset.forName("UTF-8");
        }
    }

    @SuppressWarnings({"ConstantConditions"})
    boolean getResetOnError() {
        return options.containsKey("resetOnError") && options.get("resetOnError").equals("true");
    }

    @SuppressWarnings({"ConstantConditions"})
    private boolean getUseEncryptedSharedPreferences() {
        if (failedToUseEncryptedSharedPreferences) {
            return false;
        }
        return options.containsKey("encryptedSharedPreferences") && options.get("encryptedSharedPreferences").equals("true") && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M;
    }

    boolean containsKey(String key) {
        synchronized (LOCK) {
            ensureInitialized(false);
            return preferences.contains(key);
        }
    }

    String read(String key) throws Exception {
        synchronized (LOCK) {
            ensureInitialized(false);

            String rawValue = preferences.getString(key, null);
            if (getUseEncryptedSharedPreferences()) {
                return rawValue;
            }
            return decodeRawValue(rawValue);
        }
    }

    @SuppressWarnings("unchecked")
    public Map<String, String> readAll() throws Exception {
        synchronized (LOCK) {
            ensureInitialized(false);

            Map<String, String> raw = (Map<String, String>) preferences.getAll();

            Map<String, String> all = new HashMap<>();
            for (Map.Entry<String, String> entry : raw.entrySet()) {
                String keyWithPrefix = entry.getKey();
                if (keyWithPrefix.contains(ELEMENT_PREFERENCES_KEY_PREFIX)) {
                    String key = entry.getKey().replaceFirst(ELEMENT_PREFERENCES_KEY_PREFIX + '_', "");
                    if (getUseEncryptedSharedPreferences()) {
                        all.put(key, entry.getValue());
                    } else {
                        String rawValue = entry.getValue();
                        String value = decodeRawValue(rawValue);

                        all.put(key, value);
                    }
                }
            }
            return all;
        }
    }

    void write(String key, String value) throws Exception {
        synchronized (LOCK) {
            ensureInitialized(true);

            SharedPreferences.Editor editor = preferences.edit();

            if (getUseEncryptedSharedPreferences()) {
                editor.putString(key, value);
            } else {
                byte[] result = storageCipher.encrypt(value.getBytes(charset));
                editor.putString(key, Base64.encodeToString(result, 0));
                // The prepared store of the same file takes this entry over when it is prepared again.
                prepareAnew();
            }
            editor.apply();
        }
    }

    /** Needs no proof of the master key: an entry that is gone from the file is gone for every key. */
    public void delete(String key) {
        synchronized (LOCK) {
            ensureInitialized(false);

            SharedPreferences.Editor editor = preferences.edit();
            editor.remove(key);
            editor.apply();
        }
    }

    /** In the older format it takes the keys of the file along, and so it does when nothing can open them any more. */
    void deleteAll() {
        synchronized (LOCK) {
            ensureInitialized(true);

            final SharedPreferences.Editor editor = preferences.edit();
            editor.clear();
            if (!getUseEncryptedSharedPreferences()) {
                storageCipherFactory.storeCurrentAlgorithms(editor);
            }
            editor.apply();
        }
    }

    /** [isForWriting]: with a store that is opened now. See PREPARED. */
    @SuppressWarnings({"ConstantConditions"})
    private void ensureInitialized(boolean isForWriting) {
        if (options.containsKey("sharedPreferencesName") && !((String) options.get("sharedPreferencesName")).isEmpty()) {
            SHARED_PREFERENCES_NAME = (String) options.get("sharedPreferencesName");
        }

        if (options.containsKey("preferencesKeyPrefix") && !((String) options.get("preferencesKeyPrefix")).isEmpty()) {
            ELEMENT_PREFERENCES_KEY_PREFIX = (String) options.get("preferencesKeyPrefix");
        }

        SharedPreferences nonEncryptedPreferences = applicationContext.getSharedPreferences(
                SHARED_PREFERENCES_NAME,
                Context.MODE_PRIVATE
        );
        if (storageCipher == null) {
            try {
                initStorageCipher(nonEncryptedPreferences);

            } catch (Exception e) {
                Log.e(TAG, "StorageCipher initialization failed", e);
            }
        }
        if (getUseEncryptedSharedPreferences() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                preferences = encryptedPreferences(nonEncryptedPreferences, isForWriting);
            } catch (Exception e) {
                Log.e(TAG, "EncryptedSharedPreferences initialization failed", e);
                preferences = nonEncryptedPreferences;
                failedToUseEncryptedSharedPreferences = true;
            }
        } else {
            preferences = nonEncryptedPreferences;
        }
    }

    private void initStorageCipher(SharedPreferences source) throws Exception {
        storageCipherFactory = new StorageCipherFactory(source, options);
        if (getUseEncryptedSharedPreferences()) {
            storageCipher = storageCipherFactory.getSavedStorageCipher(applicationContext);
        } else if (storageCipherFactory.requiresReEncryption()) {
            reEncryptPreferences(storageCipherFactory, source);
        } else {
            storageCipher = storageCipherFactory.getCurrentStorageCipher(applicationContext);
        }
    }

    private void reEncryptPreferences(StorageCipherFactory storageCipherFactory, SharedPreferences source) throws Exception {
        try {
            storageCipher = storageCipherFactory.getSavedStorageCipher(applicationContext);
            final Map<String, String> cache = new HashMap<>();
            for (Map.Entry<String, ?> entry : source.getAll().entrySet()) {
                Object v = entry.getValue();
                String key = entry.getKey();
                if (v instanceof String && key.contains(ELEMENT_PREFERENCES_KEY_PREFIX)) {
                    final String decodedValue = decodeRawValue((String) v);
                    cache.put(key, decodedValue);
                }
            }
            storageCipher = storageCipherFactory.getCurrentStorageCipher(applicationContext);
            final SharedPreferences.Editor editor = source.edit();
            for (Map.Entry<String, String> entry : cache.entrySet()) {
                byte[] result = storageCipher.encrypt(entry.getValue().getBytes(charset));
                editor.putString(entry.getKey(), Base64.encodeToString(result, 0));
            }
            storageCipherFactory.storeCurrentAlgorithms(editor);
            editor.apply();
            // The prepared store of the same file cannot list these names. It takes them over when it is prepared again.
            prepareAnew();
        } catch (Exception e) {
            Log.e(TAG, "re-encryption failed", e);
            storageCipher = storageCipherFactory.getSavedStorageCipher(applicationContext);
        }
    }

    /** Whether every entry was taken over. */
    private boolean checkAndMigrateToEncrypted(SharedPreferences source, SharedPreferences target) {
        try {
            for (Map.Entry<String, ?> entry : source.getAll().entrySet()) {
                Object v = entry.getValue();
                String key = entry.getKey();
                if (v instanceof String && key.contains(ELEMENT_PREFERENCES_KEY_PREFIX)) {
                    final String decodedValue = decodeRawValue((String) v);
                    target.edit().putString(key, (decodedValue)).apply();
                    source.edit().remove(key).apply();
                }
            }
            final SharedPreferences.Editor sourceEditor = source.edit();
            storageCipherFactory.removeCurrentAlgorithms(sourceEditor);
            sourceEditor.apply();
            return true;
        } catch (Exception e) {
            Log.e(TAG, "Data migration failed", e);
            return false;
        }
    }

    /**
     * The engines of a process share the files and the keys, so a call is one step for all of them: from preparing the store to its last
     * change of the file. Whoever calls something private here holds this.
     */
    static final Object LOCK = new Object();

    /**
     * The prepared store of each file, for every engine of this process, because preparing one asks the Android key store, which takes long.
     *
     * Only for reading and deleting. A kept store does not notice that its master key is gone or replaced, and what it wrote then nobody
     * could read after a restart. So writing prepares the store each time: that opens the keys of the file with the master key.
     */
    static final Map<String, Prepared> PREPARED = new HashMap<>();

    static final class Prepared {
        final SharedPreferences store;
        final String keys;
        final String prefix;

        Prepared(SharedPreferences store, String keys, String prefix) {
            this.store = store;
            this.keys = keys;
            this.prefix = prefix;
        }
    }

    /**
     * A prepared store holds the keys that its [file] had then. The file holds them as well, and it decides: when they are not the same any
     * more, what the old store writes could not be read after a restart. Entries in the older format are taken over by their prefix, so
     * another prefix prepares it again.
     */
    @RequiresApi(api = Build.VERSION_CODES.M)
    private SharedPreferences encryptedPreferences(SharedPreferences file, boolean isForWriting) throws GeneralSecurityException, IOException {
        final String keys = keysOf(file);
        final Prepared known = PREPARED.get(SHARED_PREFERENCES_NAME);
        if (known != null && !isForWriting && known.keys.equals(keys) && known.prefix.equals(ELEMENT_PREFERENCES_KEY_PREFIX)) return known.store;

        PREPARED.remove(SHARED_PREFERENCES_NAME);
        final SharedPreferences store = initializeEncryptedSharedPreferencesManager(applicationContext, file);
        final boolean complete = checkAndMigrateToEncrypted(file, store);
        // Kept only when it surely holds the keys of the file: those that were there before and still are.
        if (complete && keys != null && keys.equals(keysOf(file))) {
            PREPARED.put(SHARED_PREFERENCES_NAME, new Prepared(store, keys, ELEMENT_PREFERENCES_KEY_PREFIX));
        }
        return store;
    }

    /** Null when the file does not hold both. */
    private static String keysOf(SharedPreferences file) {
        final String names = file.getString("__androidx_security_crypto_encrypted_prefs_key_keyset__", null);
        final String values = file.getString("__androidx_security_crypto_encrypted_prefs_value_keyset__", null);
        return names == null || values == null ? null : names + '/' + values;
    }

    /** The next call prepares the store of this file again. */
    void prepareAnew() {
        synchronized (LOCK) {
            PREPARED.remove(SHARED_PREFERENCES_NAME);
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.M)
    private SharedPreferences initializeEncryptedSharedPreferencesManager(Context context, SharedPreferences file) throws GeneralSecurityException, IOException {
        // A file with keys never reaches the code that makes a master key: a new one could not open it. The builder makes one whenever the
        // key store says that there is none, and a key store that fails for a moment says so too.
        if (keysOf(file) == null) {
            new MasterKey.Builder(context)
                    .setKeyGenParameterSpec(
                            new KeyGenParameterSpec
                                    .Builder(MasterKey.DEFAULT_MASTER_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                                    .setKeySize(256).build())
                    .build();
        }
        return EncryptedSharedPreferences.create(
                SHARED_PREFERENCES_NAME,
                MasterKey.DEFAULT_MASTER_KEY_ALIAS,
                context,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        );
    }

    private String decodeRawValue(String value) throws Exception {
        if (value == null) {
            return null;
        }
        byte[] data = Base64.decode(value, 0);
        byte[] result = storageCipher.decrypt(data);

        return new String(result, charset);
    }
}
