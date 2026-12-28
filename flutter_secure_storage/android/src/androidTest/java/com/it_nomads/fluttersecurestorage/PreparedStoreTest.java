package com.it_nomads.fluttersecurestorage;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import androidx.security.crypto.MasterKey;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import io.flutter.plugin.common.BinaryMessenger;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

/** Nothing that was written may be lost, or be read from another file, because a prepared store is kept. On a device: it is about the real key store. */
@RunWith(AndroidJUnit4.class)
public class PreparedStoreTest {
    private static final String FILE = "prepared_test";
    private final Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();

    @Before
    public void clean() throws Exception {
        for (String name : new String[]{FILE, FILE + "_2", "FlutterSecureStorage"}) {
            context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit();
        }
        FlutterSecureStorage.PREPARED.clear();
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
    }

    private void makeMasterKey() throws Exception {
        new MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build();
    }

    /** An engine that uses the kept store, with the entry a. */
    private FlutterSecureStorage keeping() throws Exception {
        final FlutterSecureStorage storage = engine(FILE, true);
        storage.write(key("a"), "1");
        assertEquals("1", storage.read(key("a")));
        assertNotNull(FlutterSecureStorage.PREPARED.get(FILE));
        return storage;
    }

    /** What an engine has: an object of its own. A file name of null is a store without a name. */
    private FlutterSecureStorage engine(String file, boolean isPrepared) {
        final FlutterSecureStorage storage = new FlutterSecureStorage(context);
        use(storage, file, isPrepared);
        return storage;
    }

    private void use(FlutterSecureStorage storage, String file, boolean isPrepared) {
        final Map<String, Object> options = new HashMap<>();
        options.put("encryptedSharedPreferences", isPrepared ? "true" : "false");
        if (file != null) options.put("sharedPreferencesName", file);
        storage.options = options;
    }

    private String key(String name) {
        return "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg_" + name;
    }

    /** A new process holds no prepared store. */
    private FlutterSecureStorage afterARestart() {
        FlutterSecureStorage.PREPARED.clear();
        return engine(FILE, true);
    }

    private static KeyStore masterKeys() throws Exception {
        final KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        return keyStore;
    }

    @Test
    public void theStoreIsPreparedOnceForReading() throws Exception {
        final FlutterSecureStorage storage = keeping();
        final Object prepared = FlutterSecureStorage.PREPARED.get(FILE);
        assertEquals("1", storage.read(key("a")));
        assertTrue(engine(FILE, true).containsKey(key("a")));
        assertEquals(Collections.singletonMap("a", "1"), storage.readAll());
        storage.delete(key("a"));
        assertNull(engine(FILE, true).read(key("a")));
        assertSame(prepared, FlutterSecureStorage.PREPARED.get(FILE));
    }

    @Test
    public void itIsPreparedForEachWrite() throws Exception {
        final FlutterSecureStorage storage = keeping();
        final Object prepared = FlutterSecureStorage.PREPARED.get(FILE);
        storage.write(key("b"), "2");
        final Object next = FlutterSecureStorage.PREPARED.get(FILE);
        assertNotSame(prepared, next);
        assertEquals("1", storage.read(key("a")));
        assertEquals("2", storage.read(key("b")));
        assertSame(next, FlutterSecureStorage.PREPARED.get(FILE));
        storage.deleteAll();
        assertNotSame(next, FlutterSecureStorage.PREPARED.get(FILE));
        assertTrue(storage.readAll().isEmpty());
    }

    @Test
    public void theKeysInTheFileAreReplaced() throws Exception {
        final FlutterSecureStorage storage = keeping();
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().clear().commit();
        storage.write(key("b"), "2");
        assertEquals("2", storage.read(key("b")));
        assertEquals("2", afterARestart().read(key("b")));
    }

    @Test
    public void theMasterKeyIsGone() throws Exception {
        final FlutterSecureStorage storage = keeping();
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        storage.write(key("b"), "2");
        assertEquals("2", storage.read(key("b")));
        assertEquals("2", afterARestart().read(key("b")));
    }

    /** A key store that fails for a moment also says that there is no master key, and a new one would take the place of the good one. */
    @Test
    public void aFileWithKeysGetsNoNewMasterKey() throws Exception {
        final FlutterSecureStorage storage = keeping();
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        storage.write(key("b"), "2");
        assertEquals("2", afterARestart().read(key("b")));
        assertFalse(masterKeys().containsAlias(MasterKey.DEFAULT_MASTER_KEY_ALIAS));
    }

    @Test
    public void theMasterKeyIsAnotherOne() throws Exception {
        final FlutterSecureStorage storage = keeping();
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        makeMasterKey();
        storage.write(key("b"), "2");
        assertEquals("2", afterARestart().read(key("b")));
    }

    /** A store that is opened with one master key and kept under another one. */
    @Test
    public void theMasterKeyIsReplacedWhileTheStoreIsPrepared() throws Exception {
        keeping();
        FlutterSecureStorage.PREPARED.clear();
        final Meanwhile meanwhile = new Meanwhile("getAll", 1, () -> {
            masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
            makeMasterKey();
        });
        final FlutterSecureStorage storage = meanwhile.engine(true);
        assertEquals("1", storage.read(key("a")));
        meanwhile.join();
        storage.write(key("b"), "2");
        assertEquals("2", afterARestart().read(key("b")));
    }

    @Test
    public void theMasterKeyIsGoneAndAnEntryIsDeleted() throws Exception {
        final FlutterSecureStorage storage = keeping();
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        storage.delete(key("a"));
        for (String name : context.getSharedPreferences(FILE, Context.MODE_PRIVATE).getAll().keySet()) {
            assertTrue("Still in the file", name.startsWith("__androidx"));
        }
    }

    @Test
    public void twoEnginesBeginWithTheSameNewFile() throws Exception {
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        final CountDownLatch start = new CountDownLatch(1);
        final Thread[] engines = new Thread[2];
        final Exception[] failed = new Exception[2];
        for (int e = 0; e < 2; e++) {
            final int engine = e;
            engines[e] = new Thread(() -> {
                try {
                    final FlutterSecureStorage storage = engine(FILE, true);
                    start.await();
                    for (int i = 0; i < 20; i++) storage.write(key(engine + "-" + i), engine + " wrote " + i);
                } catch (Exception error) {
                    failed[engine] = error;
                }
            });
            engines[e].start();
        }
        start.countDown();
        for (int e = 0; e < 2; e++) engines[e].join();
        assertNull(failed[0]);
        assertNull(failed[1]);
        final FlutterSecureStorage storage = afterARestart();
        for (int e = 0; e < 2; e++) {
            for (int i = 0; i < 20; i++) assertEquals(e + " wrote " + i, storage.read(key(e + "-" + i)));
        }
    }

    /** Emptying in the older format takes the keys of the file along as well. */
    @Test
    public void oneEngineEmptiesTheFileAndTheOtherGoesOn() throws Exception {
        final FlutterSecureStorage first = engine(FILE, true);
        final FlutterSecureStorage second = engine(FILE, true);
        first.write(key("a"), "1");
        assertEquals("1", second.read(key("a")));
        use(second, FILE, false);
        second.deleteAll();
        use(second, FILE, true);
        second.write(key("b"), "2");
        first.write(key("c"), "3");
        assertNull(first.read(key("a")));
        assertEquals("2", first.read(key("b")));
        assertEquals("3", second.read(key("c")));
        final FlutterSecureStorage storage = afterARestart();
        assertEquals("2", storage.read(key("b")));
        assertEquals("3", storage.read(key("c")));
    }

    @Test
    public void eachFileAnswersForItself() throws Exception {
        final FlutterSecureStorage storage = engine(FILE, true);
        storage.write(key("a"), "of the first");
        use(storage, FILE + "_2", true);
        assertNull(storage.read(key("a")));
        storage.write(key("a"), "of the second");
        use(storage, FILE, true);
        assertEquals("of the first", storage.read(key("a")));
        use(storage, FILE + "_2", true);
        assertEquals("of the second", storage.read(key("a")));
    }

    /** As before: a store without a name goes on with the file that this engine used last. */
    @Test
    public void aStoreWithoutAName() throws Exception {
        final FlutterSecureStorage storage = engine(null, true);
        storage.write(key("a"), "of the usual file");
        use(storage, FILE, true);
        assertNull(storage.read(key("a")));
        use(storage, null, true);
        assertNull(storage.read(key("a")));
        storage.write(key("b"), "2");
        assertEquals("2", afterARestart().read(key("b")));
        assertEquals("of the usual file", engine(null, true).read(key("a")));
    }

    @Test
    public void anEntryInTheOlderFormatIsTakenOver() throws Exception {
        final FlutterSecureStorage storage = engine(FILE, true);
        storage.write(key("a"), "1");
        use(storage, FILE, false);
        storage.write(key("b"), "2");
        use(storage, FILE, true);
        assertEquals("1", storage.read(key("a")));
        assertEquals("2", storage.read(key("b")));
        assertEquals("2", afterARestart().read(key("b")));
    }

    @Test
    public void anEntryInTheOlderFormatUnderAnotherPrefixIsTakenOver() throws Exception {
        final FlutterSecureStorage other = engine(FILE, false);
        other.options.put("preferencesKeyPrefix", "other");
        other.write("other_a", "1");
        engine(FILE, true).write(key("b"), "2");
        use(other, FILE, true);
        assertEquals("1", other.read("other_a"));
        assertEquals("2", engine(FILE, true).read(key("b")));
    }

    @Test
    public void anEntryThatCouldNotBeTakenOverIsTriedAgain() throws Exception {
        final FlutterSecureStorage storage = engine(FILE, false);
        storage.write(key("a"), "1");
        final SharedPreferences file = context.getSharedPreferences(FILE, Context.MODE_PRIVATE);
        final String good = file.getString(key("a"), null);
        file.edit().putString(key("a"), "AAAA").commit();
        use(storage, FILE, true);
        storage.write(key("b"), "2");
        file.edit().putString(key("a"), good).commit();
        assertEquals("1", storage.read(key("a")));
        assertEquals("2", storage.read(key("b")));
    }

    /** One engine uses the older format, and another one writes the same entry as soon as it sees it in the file. */
    @Test
    public void theLaterWriteWins() throws Exception {
        final FlutterSecureStorage newer = engine(FILE, true);
        final FlutterSecureStorage older = engine(FILE, false);
        final SharedPreferences file = context.getSharedPreferences(FILE, Context.MODE_PRIVATE);
        older.write(key("first"), "1");
        int lost = 0;
        for (int i = 0; i < 300; i++) {
            final String entry = key("a" + i);
            newer.read(entry);
            final Thread later = new Thread(() -> {
                while (!file.contains(entry)) Thread.yield();
                try {
                    newer.write(entry, "later");
                } catch (Exception error) {
                    throw new IllegalStateException(error);
                }
            });
            later.start();
            older.write(entry, "earlier");
            later.join();
            if (!"later".equals(newer.read(entry))) lost++;
        }
        assertEquals(0, lost);
    }

    /** What is written with keys that the file does not hold any more, nobody can read, and reading everything fails from then on. */
    @Test
    public void oneEngineEmptiesTheFileWhileTheOtherWrites() throws Exception {
        final FlutterSecureStorage newer = engine(FILE, true);
        final FlutterSecureStorage older = engine(FILE, false);
        int unreadable = 0;
        for (int i = 0; i < 200; i++) {
            newer.write(key("a"), "1");
            atOnce(() -> newer.write(key("b"), "2"), i % 40, older::deleteAll);
            try {
                afterARestart().readAll();
            } catch (Exception e) {
                unreadable++;
                clean();
            }
        }
        assertEquals(0, unreadable);
    }

    /** Another engine uses the file in the older format and says in it with which algorithm. The kept store cannot list those names. */
    @Test
    public void anotherEngineChangesTheAlgorithm() throws Exception {
        final FlutterSecureStorage storage = keeping();
        final FlutterSecureStorage older = engine(FILE, false);
        older.options.put("storageCipherAlgorithm", "AES_GCM_NoPadding");
        older.containsKey(key("a"));
        assertEquals(Collections.singletonMap("a", "1"), storage.readAll());
        storage.deleteAll();
        assertTrue(storage.readAll().isEmpty());
    }

    /** While one engine re-encrypts what it read, another one takes the same entry over and writes it. */
    @Test
    public void anEntryIsWrittenWhileItIsReEncrypted() throws Exception {
        engine(FILE, false).write(key("a"), "old");
        final FlutterSecureStorage newer = engine(FILE, true);
        final Meanwhile meanwhile = new Meanwhile("edit", 1, () -> newer.read(key("a")));
        final FlutterSecureStorage older = meanwhile.engine(false);
        older.options.put("storageCipherAlgorithm", "AES_GCM_NoPadding");
        older.containsKey(key("a"));
        meanwhile.join();
        engine(FILE, true).write(key("a"), "new");
        assertEquals("new", afterARestart().read(key("a")));
        assertEquals("new", afterARestart().read(key("a")));
    }

    /** Its store holds keys then that the file has no more. */
    @Test
    public void theFileIsEmptiedWhileItsStoreIsPrepared() throws Exception {
        keeping();
        FlutterSecureStorage.PREPARED.clear();
        final Meanwhile meanwhile = new Meanwhile("getAll", 1, () -> context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().clear().commit());
        meanwhile.engine(true).read(key("a"));
        meanwhile.join();
        assertNull(FlutterSecureStorage.PREPARED.get(FILE));
        engine(FILE, true).write(key("b"), "2");
        assertEquals(Collections.singletonMap("b", "2"), afterARestart().readAll());
    }

    /** Then nothing can open the keys in the file any more, so they have to go as well. */
    @Test
    public void theMasterKeyIsGoneAndEverythingIsErased() throws Exception {
        final FlutterSecureStorage storage = keeping();
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        storage.deleteAll();
        afterARestart().write(key("b"), "2");
        for (String name : context.getSharedPreferences(FILE, Context.MODE_PRIVATE).getAll().keySet()) {
            assertTrue("Written in the older format", !name.startsWith(key("")));
        }
        assertEquals("2", afterARestart().read(key("b")));
    }

    // --- One call is one step for all engines

    /** In the older format: the first one makes the keys, and both must have the same. */
    @Test
    public void twoEnginesBeginWithAQuestionAndThenWrite() throws Exception {
        for (int i = 0; i < 15; i++) {
            context.getSharedPreferences("FlutterSecureKeyStorage", Context.MODE_PRIVATE).edit().clear().commit();
            context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().clear().commit();
            masterKeys().deleteEntry(context.getPackageName() + ".FlutterSecureStoragePluginKey");
            final FlutterSecureStorage first = engine(FILE, false);
            final FlutterSecureStorage second = engine(FILE, false);
            atOnce(() -> first.containsKey(key("a")), 0, () -> second.containsKey(key("a")));
            first.write(key("a"), "1");
            second.write(key("b"), "2");
            final FlutterSecureStorage later = engine(FILE, false);
            assertEquals("1", later.read(key("a")));
            assertEquals("2", later.read(key("b")));
        }
    }

    @Test
    public void anEntryIsTakenOverWhileItIsDeleted() throws Exception {
        engine(FILE, false).write(key("a"), "1");
        final FlutterSecureStorage newer = engine(FILE, true);
        final Meanwhile meanwhile = new Meanwhile("edit", 1, () -> newer.read(key("b")));
        meanwhile.engine(false).delete(key("a"));
        meanwhile.join();
        assertNull(newer.read(key("a")));
        assertNull(afterARestart().read(key("a")));
    }

    /** With the reset after an error: what the other engine wrote must not go with it. */
    @Test
    public void theFileIsEmptiedAndWrittenWhileEverythingIsRead() throws Exception {
        keeping();
        final FlutterSecureStorage older = engine(FILE, false);
        final FlutterSecureStorage other = engine(FILE, true);
        final Meanwhile meanwhile = new Meanwhile("getAll", 2, () -> {
            older.deleteAll();
            other.write(key("b"), "2");
        });
        FlutterSecureStorage.PREPARED.clear();
        final FlutterSecureStoragePlugin plugin = plugin(meanwhile.context);
        final Map<String, Object> options = engine(FILE, true).options;
        options.put("resetOnError", "true");
        final AtomicReference<Object> all = new AtomicReference<>();
        final CountDownLatch answers = new CountDownLatch(1);
        call(plugin, "readAll", null, null, options, all::set, answers);
        assertTrue(answers.await(10, TimeUnit.SECONDS));
        meanwhile.join();
        assertEquals("2", afterARestart().read(key("b")));
        assertEquals(Collections.singletonMap("a", "1"), all.get());
    }

    /** At the call number [nth] of [method] on the file, another engine takes its step. If it has to wait, this one goes on. */
    private final class Meanwhile {
        final Context context;
        private final AtomicReference<Exception> failed = new AtomicReference<>();
        private final Thread other;
        private int calls = 0;

        Meanwhile(String method, int nth, Step step) {
            final Context real = PreparedStoreTest.this.context;
            other = new Thread(() -> {
                try {
                    step.run();
                } catch (Exception error) {
                    failed.set(error);
                }
            });
            context = new ContextWrapper(real) {
                @Override
                public Context getApplicationContext() {
                    return this;
                }

                @Override
                public SharedPreferences getSharedPreferences(String name, int mode) {
                    final SharedPreferences file = real.getSharedPreferences(name, mode);
                    if (!name.equals(FILE)) return file;
                    return (SharedPreferences) Proxy.newProxyInstance(PreparedStoreTest.class.getClassLoader(), new Class<?>[]{SharedPreferences.class}, (proxy, called, arguments) -> {
                        final Object answer;
                        try {
                            final boolean isNow = called.getName().equals(method) && ++calls == nth;
                            // What was read is what it was before the other one's step.
                            answer = isNow && method.equals("getAll") ? new HashMap<>(file.getAll()) : isNow ? null : called.invoke(file, arguments);
                            if (isNow) {
                                other.start();
                                other.join(1500);
                                return answer != null ? answer : called.invoke(file, arguments);
                            }
                        } catch (InvocationTargetException error) {
                            throw error.getCause();
                        }
                        return answer;
                    });
                }
            };
        }

        FlutterSecureStorage engine(boolean isPrepared) {
            final FlutterSecureStorage storage = new FlutterSecureStorage(context);
            use(storage, FILE, isPrepared);
            return storage;
        }

        void join() throws Exception {
            assertTrue("The other engine never came", calls > 0);
            other.join();
            if (failed.get() != null) throw failed.get();
        }
    }

    private interface Step {
        void run() throws Exception;
    }

    /** The second one begins [after] milliseconds later, so that it meets the first one somewhere else each time. */
    private void atOnce(Step first, int after, Step second) throws Exception {
        final AtomicReference<Exception> failed = new AtomicReference<>();
        final Thread other = new Thread(() -> {
            try {
                first.run();
            } catch (Exception error) {
                failed.set(error);
            }
        });
        other.start();
        Thread.sleep(after);
        second.run();
        other.join();
        if (failed.get() != null) throw failed.get();
    }

    /** The other engine notices the loss while the first one is in the middle of its write. */
    @Test
    public void theMasterKeyIsGoneAndTwoEnginesWrite() throws Exception {
        final FlutterSecureStorage second = keeping();
        final Meanwhile meanwhile = new Meanwhile("edit", 1, () -> second.write(key("c"), "3"));
        masterKeys().deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS);
        meanwhile.engine(true).write(key("b"), "2");
        meanwhile.join();
        final FlutterSecureStorage storage = afterARestart();
        assertEquals("2", storage.read(key("b")));
        assertEquals("3", storage.read(key("c")));
    }

    @Test
    public void anEngineGoesWhileCallsWait() throws Exception {
        final AtomicReference<Throwable> crash = new AtomicReference<>();
        final Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> crash.set(error));
        try {
            final FlutterSecureStoragePlugin plugin = plugin();
            final CountDownLatch running = new CountDownLatch(1);
            final CountDownLatch gone = new CountDownLatch(1);
            final CountDownLatch answers = new CountDownLatch(3);
            final Map<String, Object> options = engine(FILE, true).options;
            options.put("resetOnError", "true");
            engine(FILE, true).write(key("a"), "1");
            final Map<String, Object> slow = new HashMap<String, Object>(options) {
                @Override
                public boolean containsKey(Object option) {
                    running.countDown();
                    try {
                        gone.await();
                    } catch (InterruptedException error) {
                        throw new IllegalStateException(error);
                    }
                    return super.containsKey(option);
                }
            };
            final Map<Integer, Object> answer = Collections.synchronizedMap(new TreeMap<>());
            call(plugin, "read", "a", null, slow, value -> answer.put(1, value), answers);
            call(plugin, "write", "b", "2", options, value -> answer.put(2, value), answers);
            call(plugin, "read", "b", null, options, value -> answer.put(3, value), answers);
            assertTrue(running.await(5, TimeUnit.SECONDS));
            plugin.onDetachedFromEngine(null);
            gone.countDown();
            final boolean answered = answers.await(5, TimeUnit.SECONDS);
            assertNull("The process would have ended", crash.get());
            assertTrue(answered);
            assertEquals("{1=1, 2=null, 3=2}", answer.toString());
            assertEquals("1", afterARestart().read(key("a")));
            assertEquals("2", afterARestart().read(key("b")));
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(before);
        }
    }

    @Test
    public void aCallFails() throws Exception {
        final FlutterSecureStorage storage = keeping();
        final SharedPreferences file = context.getSharedPreferences(FILE, Context.MODE_PRIVATE);
        for (String name : file.getAll().keySet()) {
            if (!name.startsWith("__androidx")) file.edit().putString(name, "AAAA").commit();
        }
        final Object prepared = FlutterSecureStorage.PREPARED.get(FILE);
        final CountDownLatch answers = new CountDownLatch(1);
        call(plugin(), "read", "a", null, storage.options, value -> { }, answers);
        assertTrue(answers.await(5, TimeUnit.SECONDS));
        storage.write(key("b"), "2");
        assertNotSame(prepared, FlutterSecureStorage.PREPARED.get(FILE));
        assertEquals("2", storage.read(key("b")));
    }

    private FlutterSecureStoragePlugin plugin() {
        return plugin(context);
    }

    private FlutterSecureStoragePlugin plugin(Context context) {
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

    private interface Answer {
        void is(Object value);
    }

    private void call(FlutterSecureStoragePlugin plugin, String method, String key, String value, Object options, Answer answer, CountDownLatch answers) {
        final Map<String, Object> arguments = new HashMap<>();
        arguments.put("key", key);
        arguments.put("value", value);
        arguments.put("options", options);
        plugin.onMethodCall(new MethodCall(method, arguments), new MethodChannel.Result() {
            @Override
            public void success(Object value) {
                answer.is(value);
                answers.countDown();
            }

            @Override
            public void error(String code, String message, Object details) {
                answer.is(code + ": " + message);
                answers.countDown();
            }

            @Override
            public void notImplemented() {
                answer.is("not implemented");
                answers.countDown();
            }
        });
    }
}
