package com.it_nomads.fluttersecurestorage;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.security.crypto.MasterKey;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.LooperMode;

import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import io.flutter.plugin.common.BinaryMessenger;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

/** The method "read" opens the store once, and answers what it answered when it asked containsKey() first. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = {28, 30, 34}, manifest = Config.NONE)
@LooperMode(LooperMode.Mode.INSTRUMENTATION_TEST)
public class ReadOnceTest {
    private static final String FILE = "FlutterSecureStorage";
    private static final String KEYS = "FlutterSecureKeyStorage";
    private static final String PREFIX = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg_";
    private final Context context = RuntimeEnvironment.getApplication();

    private Map<String, Object> keys;
    private final Map<String, Map<String, ?>> files = new HashMap<>();

    /** The entry a in the store, b in the older format, and x, which nobody can decode. */
    @Before
    public void aStoreWithEntries() throws Exception {
        FakeKeystore.install();
        engine(true, false).write(PREFIX + "a", "1");
        engine(false, false).write(PREFIX + "b", "2");
        file(FILE).edit().putString(PREFIX + "x", "AAAA").commit();
        for (String name : new String[]{FILE, KEYS}) files.put(name, new HashMap<>(file(name).getAll()));
        keys = FakeKeystore.keys();
    }

    private void asItWas() {
        FakeKeystore.works();
        FakeKeystore.hasAgain(keys);
        for (String name : files.keySet()) {
            final SharedPreferences.Editor editor = file(name).edit().clear();
            for (Map.Entry<String, ?> entry : files.get(name).entrySet()) editor.putString(entry.getKey(), (String) entry.getValue());
            editor.commit();
        }
    }

    private SharedPreferences file(String name) {
        return context.getSharedPreferences(name, Context.MODE_PRIVATE);
    }

    private FlutterSecureStorage engine(boolean isEncrypted, boolean resets) {
        final FlutterSecureStorage storage = new FlutterSecureStorage(context);
        storage.options = options(isEncrypted, resets);
        return storage;
    }

    private static Map<String, Object> options(boolean isEncrypted, boolean resets) {
        final Map<String, Object> options = new HashMap<>();
        options.put("encryptedSharedPreferences", isEncrypted ? "true" : "false");
        options.put("resetOnError", resets ? "true" : "false");
        return options;
    }

    @Test
    public void aReadOpensTheStoreOnce() throws Exception {
        final FlutterSecureStoragePlugin plugin = plugin();
        for (String name : new String[]{"a", "missing"}) {
            FakeKeystore.askedWhetherThere = 0;
            read(plugin, name, options(true, false));
            assertEquals(1, FakeKeystore.askedWhetherThere);
            for (int i = 1; i < 100; i++) read(plugin, name, options(true, false));
            assertEquals(100, FakeKeystore.askedWhetherThere);
        }
    }

    /** What the method did before. */
    private String before(String name, boolean isEncrypted, boolean resets) {
        final FlutterSecureStorage storage = engine(isEncrypted, resets);
        try {
            return storage.containsKey(PREFIX + name) ? storage.read(PREFIX + name) : null;
        } catch (Exception error) {
            if (!resets) return "Exception encountered: " + error;
            storage.deleteAll();
            return "Data has been reset";
        }
    }

    @Test
    public void theAnswersAreTheSame() throws Exception {
        final Runnable[] states = {
                FakeKeystore::works,
                FakeKeystore::isSilent,
                () -> FakeKeystore.fails(MasterKey.DEFAULT_MASTER_KEY_ALIAS, FakeKeystore.FOREVER),
                () -> FakeKeystore.fails(context.getPackageName() + ".FlutterSecureStoragePluginKey", FakeKeystore.FOREVER),
        };
        for (int state = 0; state < states.length; state++) {
            for (String name : new String[]{"a", "b", "x", "missing"}) {
                for (int i = 0; i < 4; i++) {
                    final boolean isEncrypted = i % 2 == 0;
                    final boolean resets = i > 1;
                    asItWas();
                    states[state].run();
                    final String expected = before(name, isEncrypted, resets);
                    final java.util.Set<String> left = names();
                    asItWas();
                    states[state].run();
                    final String which = name + ", state " + state + ", encrypted " + isEncrypted + ", resets " + resets;
                    assertEquals(which, expected, read(plugin(), name, options(isEncrypted, resets)));
                    assertEquals(which, left, names());
                }
            }
        }
    }

    /** The names in the older format, and how many others: those are encrypted. */
    private java.util.Set<String> names() {
        final java.util.Set<String> names = new java.util.TreeSet<>();
        int others = 0;
        for (String name : file(FILE).getAll().keySet()) {
            if (name.startsWith(PREFIX)) names.add(name);
            else others++;
        }
        names.add("and " + others);
        return names;
    }

    /** The key of the older format cannot be had at the first question only. An error would reset everything here. */
    @Test
    public void theOlderFormatHasItsSecondChance() throws Exception {
        asItWas();
        FakeKeystore.isSilentAt(question -> question == 1);
        final String answer = read(plugin(), "b", options(false, true));
        // Until Android 11 a wrong "there is no key" makes a new one, and then nobody can decode the entry, as before.
        if (android.os.Build.VERSION.SDK_INT >= 31) assertEquals("2", answer);
        else assertEquals("Data has been reset", answer);
    }

    private FlutterSecureStoragePlugin plugin() {
        final FlutterSecureStoragePlugin plugin = new FlutterSecureStoragePlugin();
        plugin.initInstance(new BinaryMessenger() {
            @Override
            public void send(String channel, ByteBuffer message) {
            }

            @Override
            public void send(String channel, ByteBuffer message, BinaryReply callback) {
            }

            @Override
            public void setMessageHandler(String channel, BinaryMessageHandler handler) {
            }
        }, context);
        return plugin;
    }

    private static String read(FlutterSecureStoragePlugin plugin, String name, Map<String, Object> options) throws Exception {
        final Map<String, Object> arguments = new HashMap<>();
        arguments.put("key", name);
        arguments.put("options", options);
        final AtomicReference<String> answer = new AtomicReference<>();
        final CountDownLatch answered = new CountDownLatch(1);
        plugin.onMethodCall(new MethodCall("read", arguments), new MethodChannel.Result() {
            @Override
            public void success(Object value) {
                answer.set((String) value);
                answered.countDown();
            }

            @Override
            public void error(String code, String message, Object details) {
                answer.set(code + ": " + ((String) details).split("\n")[0]);
                answered.countDown();
            }

            @Override
            public void notImplemented() {
                answered.countDown();
            }
        });
        assertTrue(answered.await(10, TimeUnit.SECONDS));
        return answer.get();
    }
}
