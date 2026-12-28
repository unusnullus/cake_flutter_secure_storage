package com.it_nomads.fluttersecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.RequiresApi;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;

import com.it_nomads.fluttersecurestorage.ciphers.StorageCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import javax.crypto.AEADBadTagException;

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
    /** What this call uses: EncryptedSharedPreferences, or the older format, which is also the fallback. See staysOnFallback. */
    private boolean usesEncryptedPreferences = false;
    /** There are entries in the file that this call cannot open. */
    private boolean holdsClosedEntries = false;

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
        return options.containsKey("encryptedSharedPreferences") && options.get("encryptedSharedPreferences").equals("true") && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M;
    }

    boolean containsKey(String key) throws SecureStoreUnavailableException {
        synchronized (LOCK) {
            ensureInitialized(false);
            requireAnswer(key);
            return preferences.contains(key);
        }
    }

    String read(String key) throws Exception {
        synchronized (LOCK) {
            ensureInitialized(false);
            requireAnswer(key);

            String rawValue = preferences.getString(key, null);
            if (usesEncryptedPreferences) {
                return rawValue;
            }
            try {
                return decodeRawValue(rawValue);
            } catch (Exception e) {
                // A left-over entry that nobody can decode. That is no reason to reset the others.
                throw holdsClosedEntries ? closedEntry() : e;
            }
        }
    }

    @SuppressWarnings("unchecked")
    public Map<String, String> readAll() throws Exception {
        synchronized (LOCK) {
            ensureInitialized(false);
            if (holdsClosedEntries) throw closedEntry();

            Map<String, String> raw = (Map<String, String>) preferences.getAll();

            Map<String, String> all = new HashMap<>();
            for (Map.Entry<String, String> entry : raw.entrySet()) {
                String keyWithPrefix = entry.getKey();
                if (keyWithPrefix.contains(ELEMENT_PREFERENCES_KEY_PREFIX)) {
                    String key = entry.getKey().replaceFirst(ELEMENT_PREFERENCES_KEY_PREFIX + '_', "");
                    if (usesEncryptedPreferences) {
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
            requireAnswer(key);

            SharedPreferences.Editor editor = preferences.edit();

            if (usesEncryptedPreferences) {
                editor.putString(key, value);
            } else {
                if (storageCipher == null) throw new SecureStoreUnavailableException(new GeneralSecurityException("No key for an entry in the older format"));
                byte[] result = storageCipher.encrypt(value.getBytes(charset));
                editor.putString(key, Base64.encodeToString(result, 0));
                // The prepared store of the same file takes this entry over when it is prepared again.
                prepareAnew();
            }
            editor.apply();
        }
    }

    /** Needs no proof of the master key: an entry that is gone from the file is gone for every key. */
    public void delete(String key) throws SecureStoreUnavailableException {
        synchronized (LOCK) {
            ensureInitialized(false);

            SharedPreferences.Editor editor = preferences.edit();
            editor.remove(key);
            editor.apply();
            if (holdsClosedEntries) throw closedEntry();
        }
    }

    /** In the older format it takes the keys of the file along, and so it does when the store cannot be opened. */
    void deleteAll() {
        synchronized (LOCK) {
            try {
                ensureInitialized(true);
            } catch (SecureStoreUnavailableException e) {
                preferences = applicationContext.getSharedPreferences(SHARED_PREFERENCES_NAME, Context.MODE_PRIVATE);
                usesEncryptedPreferences = false;
                prepareAnew();
            }

            final SharedPreferences.Editor editor = preferences.edit();
            editor.clear();
            if (!usesEncryptedPreferences) {
                storageCipherFactory.storeCurrentAlgorithms(editor);
            }
            editor.apply();
        }
    }

    /** [isForWriting]: with a store that is opened now. See PREPARED. */
    @SuppressWarnings({"ConstantConditions"})
    private void ensureInitialized(boolean isForWriting) throws SecureStoreUnavailableException {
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
        holdsClosedEntries = false;
        final SharedPreferences encrypted = getUseEncryptedSharedPreferences() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                ? encryptedPreferences(nonEncryptedPreferences, isForWriting) : null;
        usesEncryptedPreferences = encrypted != null;
        preferences = usesEncryptedPreferences ? encrypted : nonEncryptedPreferences;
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
    private SharedPreferences encryptedPreferences(SharedPreferences file, boolean isForWriting) throws SecureStoreUnavailableException {
        final String keys = keysOf(file);
        final Prepared known = PREPARED.get(SHARED_PREFERENCES_NAME);
        if (known != null && !isForWriting && known.keys.equals(keys) && known.prefix.equals(ELEMENT_PREFERENCES_KEY_PREFIX)) return known.store;

        boolean wasLost = false;
        for (int attempt = 0; ; attempt++) {
            try {
                final SharedPreferences store = prepared(file, keys);
                CLOSED.remove(SHARED_PREFERENCES_NAME);
                LOST.remove(SHARED_PREFERENCES_NAME);
                forgetClosed();
                return store;
            } catch (Exception e) {
                // Often it is over at once. Only the first call of many waits for that, and the first one that would take the store for lost.
                final boolean isLost = isLost(e);
                final boolean isNew = CLOSED.add(SHARED_PREFERENCES_NAME) || isLost && !LOST.contains(SHARED_PREFERENCES_NAME);
                if (attempt == 0 && isNew) {
                    wasLost = isLost;
                    SystemClock.sleep(100);
                    continue;
                }
                if (isLost && wasLost) LOST.add(SHARED_PREFERENCES_NAME);
                Log.e(TAG, "EncryptedSharedPreferences initialization failed", e);
                if (!staysOnFallback(file, isLost && LOST.contains(SHARED_PREFERENCES_NAME))) {
                    // A kept store stays: it can still be read.
                    throw new SecureStoreUnavailableException(e);
                }
                prepareAnew();
                return null;
            }
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.M)
    private SharedPreferences prepared(SharedPreferences file, String keys) throws GeneralSecurityException, IOException {
        final SharedPreferences store = initializeEncryptedSharedPreferencesManager(applicationContext, file);
        final boolean complete = checkAndMigrateToEncrypted(file, store);
        // Kept only when it surely holds the keys of the file: those that were there before and still are.
        prepareAnew();
        if (complete && keys != null && keys.equals(keysOf(file))) {
            PREPARED.put(SHARED_PREFERENCES_NAME, new Prepared(store, keys, ELEMENT_PREFERENCES_KEY_PREFIX));
        }
        return store;
    }

    // --- When the store does not open

    /** The files whose store did not open the last time, those that are lost, and those for which this start of the app is counted. */
    static final Set<String> CLOSED = new HashSet<>();
    static final Set<String> LOST = new HashSet<>();
    static final Set<String> COUNTED = new HashSet<>();
    private static final String ON_FALLBACK = "fallback";
    /** Whether somebody has opened the app since this process began: a process can also be there for a push message only. */
    static volatile boolean hasScreen = false;

    /**
     * Whether the plugin stays on its fallback, as before. Otherwise the caller gets an error, and the next call tries again: entries that
     * cannot be read now are not missing.
     */
    private boolean staysOnFallback(SharedPreferences file, boolean isLost) {
        if (keysOf(file) == null || isLost) return true;
        final boolean isMixed = hasOlderEntries(file);
        final SharedPreferences note = closedNote(applicationContext);
        final boolean isOnFallback = note.getBoolean(ON_FALLBACK, false);
        // As before, and in every file: they have one master key.
        if (!note.getBoolean(SHARED_PREFERENCES_NAME + ".opened", false) && (isMixed || isOnFallback)) {
            if (!isOnFallback) note.edit().putBoolean(ON_FALLBACK, true).apply();
            return true;
        }
        if (neverOpens()) return true;
        // An entry in the older format is served, and nothing is said of the others.
        holdsClosedEntries = isMixed;
        return isMixed;
    }

    private void requireAnswer(String key) throws SecureStoreUnavailableException {
        if (holdsClosedEntries && !preferences.contains(key)) throw closedEntry();
    }

    private static SecureStoreUnavailableException closedEntry() {
        return new SecureStoreUnavailableException(new GeneralSecurityException("There may be another entry of that name"));
    }

    /** Entries in the older format that were not taken over yet. */
    private boolean hasOlderEntries(SharedPreferences file) {
        for (String name : file.getAll().keySet()) {
            if (name.startsWith(ELEMENT_PREFERENCES_KEY_PREFIX + '_')) return true;
        }
        return false;
    }

    /** The master key is another one, or it is gone. */
    private boolean isLost(Exception failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            // The library tries the master key out before it uses it, so this is about the keys of the file.
            if (cause instanceof AEADBadTagException) return true;
        }
        try {
            final KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);
            // Until Android 11 a key store that fails says that there is no key. One that gives the other key of this plugin does answer.
            final String other = applicationContext.getPackageName() + ".FlutterSecureStoragePluginKey";
            return keyStore.getKey(other, null) != null
                    && keyStore.getKey(MasterKey.DEFAULT_MASTER_KEY_ALIAS, null) == null
                    && keyStore.getKey(other, null) != null;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * On some phones the key store breaks for good, and an error would lock the person out for ever.
     */
    private boolean neverOpens() {
        final SharedPreferences note = closedNote(applicationContext);
        final String since = SHARED_PREFERENCES_NAME + ".since", starts = SHARED_PREFERENCES_NAME + ".starts";
        final long now = System.currentTimeMillis();
        long first = note.getLong(since, now);
        int count = note.getInt(starts, 0);
        if (first > now) { // The clock was in the future then.
            first = now;
            count = 0;
            COUNTED.remove(SHARED_PREFERENCES_NAME);
        }
        if (hasScreen && COUNTED.add(SHARED_PREFERENCES_NAME)) count++;
        if (first != note.getLong(since, 0) || count != note.getInt(starts, 0)) note.edit().putLong(since, first).putInt(starts, count).apply();
        return now - first > 24 * 60 * 60 * 1000L && count >= 3;
    }

    /** Leaves the mark that this version has opened the store. */
    private void forgetClosed() {
        final SharedPreferences note = closedNote(applicationContext);
        final String since = SHARED_PREFERENCES_NAME + ".since";
        final String opened = SHARED_PREFERENCES_NAME + ".opened";
        if (note.contains(since) || note.contains(ON_FALLBACK) || !note.getBoolean(opened, false)) {
            note.edit().putBoolean(opened, true).remove(ON_FALLBACK).remove(since).remove(SHARED_PREFERENCES_NAME + ".starts").apply();
        }
        COUNTED.remove(SHARED_PREFERENCES_NAME);
    }

    /** Not in the file of the store: the library cannot list a file that holds a name that it did not write. */
    static SharedPreferences closedNote(Context context) {
        return context.getSharedPreferences("FlutterSecureStorageClosed", Context.MODE_PRIVATE);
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
        // key store says that there is none, and a key store that fails for a moment says so too. All files of the app have the same one.
        if (keysOf(file) == null) {
            final KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);
            if (keyStore.getKey(MasterKey.DEFAULT_MASTER_KEY_ALIAS, null) == null) {
                if (isMasterKeyNeeded()) throw new GeneralSecurityException("Another file needs the master key that the key store does not give");
                new MasterKey.Builder(context)
                        .setKeyGenParameterSpec(
                                new KeyGenParameterSpec
                                        .Builder(MasterKey.DEFAULT_MASTER_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                                        .setKeySize(256).build())
                        .build();
            }
        }
        return EncryptedSharedPreferences.create(
                SHARED_PREFERENCES_NAME,
                MasterKey.DEFAULT_MASTER_KEY_ALIAS,
                context,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        );
    }

    /**
     * Whether any preferences of the app hold keys that a master key has sealed. Only asked for a new file whose master key is not there.
     * Read from the disk piece by piece: asking Android for every file would keep them all in memory from then on.
     */
    private boolean isMasterKeyNeeded() throws IOException {
        if (!PREPARED.isEmpty()) return true;
        final File[] files = new File(applicationContext.getApplicationInfo().dataDir, "shared_prefs").listFiles();
        if (files == null) return false;
        for (File file : files) {
            // The end of one piece and the beginning of the next one are looked at together.
            final String sought = "__androidx_security_crypto_encrypted_prefs_";
            final char[] piece = new char[8192];
            String end = "";
            try (Reader reader = new InputStreamReader(new FileInputStream(file), StandardCharsets.ISO_8859_1)) {
                for (int length; (length = reader.read(piece)) > 0; ) {
                    final String text = end + new String(piece, 0, length);
                    if (text.contains(sought)) return true;
                    end = text.substring(Math.max(0, text.length() - sought.length()));
                }
            }
        }
        return false;
    }

    private String decodeRawValue(String value) throws Exception {
        if (value == null) {
            return null;
        }
        if (storageCipher == null) throw new SecureStoreUnavailableException(new GeneralSecurityException("No key for an entry in the older format"));
        byte[] data = Base64.decode(value, 0);
        byte[] result = storageCipher.decrypt(data);

        return new String(result, charset);
    }
}
