package com.it_nomads.fluttersecurestorage;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

import androidx.security.crypto.MasterKey;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.LooperMode;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import io.flutter.plugin.common.BinaryMessenger;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

/**
 * A store that cannot be opened is not an empty one. With a key store that can be told to fail, which no device can: until Android 11 it says
 * then that there is no key, and since Android 12 it throws.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = {28, 30, 34}, manifest = Config.NONE)
@LooperMode(LooperMode.Mode.INSTRUMENTATION_TEST)
public class ClosedStoreTest {
    private static final String FILE = "FlutterSecureStorage";
    private static final String OTHER = "other";
    private static final String MASTER = MasterKey.DEFAULT_MASTER_KEY_ALIAS;
    private static final long DAY = 24 * 60 * 60 * 1000L;
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void clean() {
        FakeKeystore.install();
        aNewProcess();
    }

    private static void aNewProcess() {
        FlutterSecureStorage.PREPARED.clear();
        FlutterSecureStorage.CLOSED.clear();
        FlutterSecureStorage.COUNTED.clear();
        FlutterSecureStorage.LOST.clear();
        FlutterSecureStorage.hasScreen = false;
    }

    private FlutterSecureStorage engine(String file, boolean isPrepared) {
        final FlutterSecureStorage storage = new FlutterSecureStorage(context);
        use(storage, file, isPrepared);
        return storage;
    }

    private static void use(FlutterSecureStorage storage, String file, boolean isPrepared) {
        final Map<String, Object> options = new HashMap<>();
        options.put("encryptedSharedPreferences", isPrepared ? "true" : "false");
        options.put("sharedPreferencesName", file);
        storage.options = options;
    }

    private static String key(String name) {
        return "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg_" + name;
    }

    private SharedPreferences file(String name) {
        return context.getSharedPreferences(name, Context.MODE_PRIVATE);
    }

    private byte[] onDisk(String name) throws Exception {
        file(name).edit().commit(); // Waits until what was applied is written.
        return Files.readAllBytes(new File(context.getDataDir(), "shared_prefs/" + name + ".xml").toPath());
    }

    /** The app ran before and has the entry a in it. */
    private void aStoreWithAnEntry() throws Exception {
        engine(FILE, true).write(key("a"), "1");
        aNewProcess();
    }

    private interface Call {
        void run() throws Exception;
    }

    private static void saysClosed(Call call) {
        final Exception error = assertThrows(Exception.class, call::run);
        assertEquals("SecureStoreUnavailableException", error.getClass().getSimpleName());
    }

    private boolean hasOlderEntries() {
        for (String name : file(FILE).getAll().keySet()) {
            if (name.startsWith(key(""))) return true;
        }
        return false;
    }

    @Test
    public void whatCannotBeOpenedIsNotMissing() throws Exception {
        aStoreWithAnEntry();
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.isSilent();
        saysClosed(() -> storage.read(key("a")));
        saysClosed(() -> storage.containsKey(key("a")));
        saysClosed(storage::readAll);
        saysClosed(() -> storage.write(key("b"), "2"));
        saysClosed(() -> storage.delete(key("a")));
        FakeKeystore.works();
        assertEquals("1", storage.read(key("a")));
        assertFalse(storage.containsKey(key("b")));
        assertEquals(Collections.singletonMap("a", "1"), storage.readAll());
    }

    @Test
    public void aWriteThatFailsLeavesTheEntryAsItWas() throws Exception {
        aStoreWithAnEntry();
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.isSilent();
        saysClosed(() -> storage.write(key("a"), "2"));
        assertFalse(hasOlderEntries());
        FakeKeystore.works();
        aNewProcess();
        assertEquals("1", engine(FILE, true).read(key("a")));
    }

    @Test
    public void theFileStaysAsItWas() throws Exception {
        aStoreWithAnEntry();
        final Map<String, ?> entries = new HashMap<>(file(FILE).getAll());
        final byte[] bytes = onDisk(FILE);
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.isSilent();
        saysClosed(() -> storage.read(key("a")));
        saysClosed(() -> storage.write(key("b"), "2"));
        assertArrayEquals(bytes, onDisk(FILE));
        FakeKeystore.works();
        assertEquals("1", storage.read(key("a")));
        assertEquals(entries, file(FILE).getAll());
        assertArrayEquals(bytes, onDisk(FILE));
        aNewProcess();
        assertEquals("1", engine(FILE, true).read(key("a")));
        assertArrayEquals(bytes, onDisk(FILE));
    }

    /** A failure at one question only: nobody notices. */
    @Test
    public void itIsTriedOnceMoreAtOnce() throws Exception {
        for (int nth = 1; nth <= 3; nth++) {
            clean();
            file(FILE).edit().clear().commit();
            aStoreWithAnEntry();
            final Object master = FakeKeystore.key(MASTER);
            final FlutterSecureStorage storage = engine(FILE, true);
            FakeKeystore.failsAt(MASTER, nth);
            assertEquals("1", storage.read(key("a")));
            storage.write(key("b"), "2");
            assertFalse(hasOlderEntries());
            assertSame(master, FakeKeystore.key(MASTER));
            assertEquals("2", storage.read(key("b")));
        }
    }

    /** The outage is over in the middle of the questions, or for one of them: "there is no key" is not believed then. */
    @Test
    public void theKeyStoreComesBackMeanwhile() throws Exception {
        for (int i = 1; i <= 24; i++) {
            clean();
            file(FILE).edit().clear().commit();
            aStoreWithAnEntry();
            final Object master = FakeKeystore.key(MASTER);
            final FlutterSecureStorage storage = engine(FILE, true);
            final int nth = (i + 1) / 2;
            final boolean isOver = i % 2 == 0;
            FakeKeystore.isSilentAt(question -> isOver ? question <= nth : question != nth);
            try {
                assertEquals((isOver ? "Over after " : "Only an answer at ") + nth, "1", storage.read(key("a")));
            } catch (SecureStoreUnavailableException error) {
                FakeKeystore.works();
                assertEquals("1", storage.read(key("a")));
            }
            assertSame(master, FakeKeystore.key(MASTER));
        }
    }

    /** Not the first failure of this process, and "there is no master key" is wrong for a moment. */
    @Test
    public void theMasterKeyIsMissingForAMoment() throws Exception {
        aStoreWithAnEntry();
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.isSilent();
        saysClosed(() -> storage.read(key("a")));
        FakeKeystore.works();
        final Object master = FakeKeystore.key(MASTER);
        // The other key of the plugin is there, so the key store seems to answer.
        FakeKeystore.failsFor(MASTER, 50);
        if (Build.VERSION.SDK_INT < 31) assertEquals("1", storage.read(key("a")));
        else saysClosed(() -> storage.read(key("a"))); // It throws, so nobody takes it for lost, and nothing waits.
        assertSame(master, FakeKeystore.key(MASTER));
    }

    @Test
    public void aStoreThatIsOpenGoesOnReading() throws Exception {
        engine(FILE, true).write(key("a"), "1");
        final FlutterSecureStorage storage = engine(FILE, true);
        assertEquals("1", storage.read(key("a")));
        FakeKeystore.isSilent();
        saysClosed(() -> storage.write(key("b"), "2"));
        assertEquals("1", storage.read(key("a")));
        assertEquals(Collections.singletonMap("a", "1"), storage.readAll());
        storage.delete(key("a"));
        assertNull(storage.read(key("a")));
        FakeKeystore.works();
        storage.write(key("b"), "2");
        aNewProcess();
        assertEquals(Collections.singletonMap("b", "2"), engine(FILE, true).readAll());
    }

    @Test
    public void anotherFileIsNotBlamedForIt() throws Exception {
        aStoreWithAnEntry();
        final FlutterSecureStorage storage = engine(OTHER, true);
        FakeKeystore.isSilent();
        assertNull(storage.read(key("x")));
        saysClosed(() -> storage.write(key("x"), "no key at all"));
        FakeKeystore.works();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        storage.write(key("x"), "9");
        FakeKeystore.works();
        use(storage, FILE, true);
        assertEquals("1", storage.read(key("a")));
        use(storage, OTHER, true);
        assertEquals("9", storage.read(key("x")));
        assertFalse("It is taken over", file(OTHER).contains(key("x")));
    }

    @Test
    public void theMasterKeyIsGone() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.forget(MASTER);
        final FlutterSecureStorage storage = engine(FILE, true);
        assertNull(storage.read(key("a")));
        storage.write(key("b"), "2");
        assertEquals("2", storage.read(key("b")));
        aNewProcess();
        assertEquals("2", engine(FILE, true).read(key("b")));
    }

    @Test
    public void theMasterKeyIsAnotherOne() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.forget(MASTER);
        new MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build();
        final FlutterSecureStorage storage = engine(FILE, true);
        assertNull(storage.read(key("a")));
        storage.write(key("b"), "2");
        aNewProcess();
        assertEquals("2", engine(FILE, true).read(key("b")));
    }

    /** With the released version, which leaves no mark. */
    private void thisVersionHasNeverOpenedIt() {
        FlutterSecureStorage.closedNote(context).edit().clear().commit();
        aNewProcess();
    }

    /** The fallback stays for them, as before. */
    @Test
    public void anUpdateLocksNobodyOut() throws Exception {
        aStoreWithAnEntry();
        engine(FILE, false).write(key("b"), "2");
        thisVersionHasNeverOpenedIt();
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        assertEquals("2", storage.read(key("b")));
        assertNull(storage.read(key("a")));
        assertEquals(Collections.singletonMap("b", "2"), storage.readAll());
        storage.write(key("c"), "3");
        assertEquals("3", storage.read(key("c")));
        storage.delete(key("a"));
        storage.delete(key("c"));
        assertNull(storage.read(key("c")));
        FakeKeystore.works();
        assertEquals("{a=1, b=2}", new java.util.TreeMap<>(storage.readAll()).toString());
        assertFalse(hasOlderEntries());
    }

    /** Known for the phone, not only for one file. */
    @Test
    public void anUpdateLocksNobodyOutOfAnotherFile() throws Exception {
        aStoreWithAnEntry();
        engine(OTHER, true).write(key("x"), "9");
        engine(FILE, false).write(key("b"), "2");
        thisVersionHasNeverOpenedIt();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        engine(FILE, true).delete(key("b"));
        aNewProcess();
        assertNull(engine(FILE, true).read(key("a")));
        assertNull(engine(OTHER, true).read(key("x")));
        engine(FILE, true).write(key("c"), "3");
        assertEquals("3", engine(FILE, true).read(key("c")));
        FakeKeystore.works();
        assertEquals("1", engine(FILE, true).read(key("a")));
        assertEquals("9", engine(OTHER, true).read(key("x")));
        aNewProcess();
        if (Build.VERSION.SDK_INT < 31) return; // There a key store that gives the other key and not this one has lost it.
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        saysClosed(() -> engine(FILE, true).read(key("a")));
        saysClosed(() -> engine(OTHER, true).read(key("x")));
    }

    @Test
    public void anEntryThatNobodyCanDecodeResetsNothing() throws Exception {
        assumeTrue("Before, a key store that gives the other key and not this one has lost it", Build.VERSION.SDK_INT >= 31);
        aStoreWithAnEntry();
        file(FILE).edit().putString(key("x"), "AAAA").commit();
        final Map<String, Object> options = engine(FILE, true).options;
        options.put("resetOnError", "true");
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        final FlutterSecureStorage storage = engine(FILE, true);
        saysClosed(() -> storage.read(key("x")));
        assertEquals("SecureStoreUnavailable", ask(plugin(), "read", options));
        FakeKeystore.works();
        assertEquals("1", storage.read(key("a")));
    }

    /** One that nobody can decode stays there for good, and must not hide the others at every short failure. */
    @Test
    public void anEntryInTheOlderFormatDoesNotHideTheOthers() throws Exception {
        assumeTrue("Before, a key store that gives the other key and not this one has lost it", Build.VERSION.SDK_INT >= 31);
        aStoreWithAnEntry();
        engine(FILE, false).write(key("b"), "2");
        aNewProcess();
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        assertEquals("2", storage.read(key("b")));
        assertTrue(storage.containsKey(key("b")));
        saysClosed(() -> storage.read(key("a")));
        saysClosed(() -> storage.containsKey(key("a")));
        saysClosed(storage::readAll);
        saysClosed(() -> storage.write(key("a"), "new"));
        storage.write(key("b"), "3");
        assertEquals("3", storage.read(key("b")));
        FakeKeystore.works();
        assertEquals("{a=1, b=3}", new java.util.TreeMap<>(storage.readAll()).toString());
    }

    /** Broken for a week from the start, with an entry that nobody can decode, then open once, then silent for a moment. */
    @Test
    public void aStoreThatWasBrokenOpensAgain() throws Exception {
        assumeTrue("Before, a key store that gives the other key and not this one has lost it", Build.VERSION.SDK_INT >= 31);
        aStoreWithAnEntry();
        engine(FILE, false).write(key("b"), "2");
        file(FILE).edit().putString(key("x"), "AAAA").commit();
        thisVersionHasNeverOpenedIt();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        for (int day = 0; day < 7; day++) {
            aNewProcess();
            FlutterSecureStorage.hasScreen = true;
            assertNull(engine(FILE, true).read(key("a")));
            assertEquals("2", engine(FILE, true).read(key("b")));
        }
        FakeKeystore.works();
        aNewProcess();
        assertEquals("1", engine(FILE, true).read(key("a")));
        aNewProcess();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        final FlutterSecureStorage storage = engine(FILE, true);
        saysClosed(() -> storage.read(key("a")));
        FakeKeystore.works();
        assertEquals("1", storage.read(key("a")));
    }

    /** Another entry of the same name can still be there, and nobody can look. */
    @Test
    public void aDeletionThatIsNotCertainSaysSo() throws Exception {
        assumeTrue("Before, a key store that gives the other key and not this one has lost it", Build.VERSION.SDK_INT >= 31);
        aStoreWithAnEntry();
        engine(FILE, false).write(key("a"), "2");
        engine(FILE, false).write(key("b"), "3");
        aNewProcess();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        final FlutterSecureStorage storage = engine(FILE, true);
        saysClosed(() -> storage.delete(key("a")));
        assertFalse(file(FILE).contains(key("a")));
        assertEquals("3", storage.read(key("b")));
        FakeKeystore.works();
        assertEquals("1", storage.read(key("a")));
        storage.delete(key("a"));
        assertNull(storage.read(key("a")));
    }

    /** It must not fail for ever. */
    @Test
    public void aDeletionSucceedsWhenTheStoreNeverOpens() throws Exception {
        aStoreWithAnEntry();
        engine(FILE, false).write(key("b"), "2");
        engine(FILE, false).write(key("c"), "3");
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        for (int start = 0; start < 3; start++) {
            aNewProcess();
            FlutterSecureStorage.hasScreen = true;
            assertEquals("2", engine(FILE, true).read(key("b")));
            if (start == 0) itBegan(DAY + 1000);
        }
        final FlutterSecureStorage storage = engine(FILE, true);
        storage.delete(key("b"));
        assertNull(storage.read(key("b")));
        assertEquals("3", storage.read(key("c")));
    }

    @Test
    public void everythingCanBeErased() throws Exception {
        aStoreWithAnEntry();
        final FlutterSecureStorage storage = engine(FILE, true);
        FakeKeystore.isSilent();
        storage.deleteAll();
        FakeKeystore.works();
        assertTrue(storage.readAll().isEmpty());
        storage.write(key("b"), "2");
        assertFalse(hasOlderEntries());
        aNewProcess();
        assertEquals(Collections.singletonMap("b", "2"), engine(FILE, true).readAll());
    }

    /** The reset after an error is for entries that cannot be read, not for a store that is closed for a moment. */
    @Test
    public void theAppGetsTheErrorAndNothingIsReset() throws Exception {
        aStoreWithAnEntry();
        final Map<String, Object> options = engine(FILE, true).options;
        options.put("resetOnError", "true");
        final FlutterSecureStoragePlugin plugin = plugin();
        FakeKeystore.isSilent();
        for (String method : new String[]{"read", "containsKey", "readAll", "write", "delete"}) {
            assertEquals(method, "SecureStoreUnavailable", ask(plugin, method, options));
        }
        FakeKeystore.works();
        assertEquals("1", ask(plugin, "read", options));
    }

    // --- A key store that never comes back

    private void aStartThatFails(boolean withScreen) {
        aNewProcess();
        FlutterSecureStorage.hasScreen = withScreen;
        saysClosed(() -> engine(FILE, true).read(key("a")));
    }

    private void itBegan(long ago) {
        FlutterSecureStorage.closedNote(context).edit().putLong(FILE + ".since", System.currentTimeMillis() - ago).commit();
    }

    @Test
    public void nobodyIsLockedOutWhenTheStoreNeverOpens() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.isSilent();
        for (int start = 0; start < 5; start++) aStartThatFails(true); // On the first day.
        itBegan(DAY + 1000);
        aNewProcess();
        FlutterSecureStorage.hasScreen = true;
        FakeKeystore.works();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        final FlutterSecureStorage storage = engine(FILE, true);
        assertNull(storage.read(key("a")));
        storage.write(key("b"), "2");
        aNewProcess();
        assertEquals("2", engine(FILE, true).read(key("b")));
        FakeKeystore.works();
        assertEquals("{a=1, b=2}", new java.util.TreeMap<>(engine(FILE, true).readAll()).toString());
        assertEquals(Collections.singletonMap(FILE + ".opened", true), FlutterSecureStorage.closedNote(context).getAll());
    }

    @Test
    public void itIsNotTakenForBrokenTooEarly() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.isSilent();
        aStartThatFails(true);
        itBegan(10 * DAY);
        saysClosed(() -> engine(FILE, true).read(key("a"))); // Still the same start.
        aStartThatFails(true);
        saysClosed(() -> engine(FILE, true).read(key("a")));
    }

    @Test
    public void aProcessForAPushMessageIsNoStart() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.isSilent();
        aStartThatFails(false);
        itBegan(10 * DAY);
        for (int push = 0; push < 10; push++) aStartThatFails(false);
        aStartThatFails(true);
        aStartThatFails(true);
        // The person opens the app while a process that a push started is still there.
        aStartThatFails(false);
        FlutterSecureStorage.hasScreen = true;
        assertNull(engine(FILE, true).read(key("a")));
    }

    @Test
    public void aGoodStartBeginsAnew() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.isSilent();
        aStartThatFails(true);
        aStartThatFails(true);
        itBegan(10 * DAY);
        FakeKeystore.works();
        aNewProcess();
        assertEquals("1", engine(FILE, true).read(key("a")));
        assertEquals(Collections.singletonMap(FILE + ".opened", true), FlutterSecureStorage.closedNote(context).getAll());
        FakeKeystore.isSilent();
        aStartThatFails(true);
    }

    @Test
    public void theClockWasInTheFuture() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.isSilent();
        for (int start = 0; start < 3; start++) aStartThatFails(true);
        itBegan(-10 * DAY);
        aStartThatFails(true);
        assertEquals(1, FlutterSecureStorage.closedNote(context).getInt(FILE + ".starts", 0));
        itBegan(2 * DAY);
        aStartThatFails(true);
        aNewProcess();
        FlutterSecureStorage.hasScreen = true;
        FakeKeystore.works();
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        assertNull(engine(FILE, true).read(key("a")));
    }

    // --- One master key for all files

    @Test
    public void aNewFileMakesNoNewMasterKeyForTheOthers() throws Exception {
        aStoreWithAnEntry();
        final Object master = FakeKeystore.key(MASTER);
        final FlutterSecureStorage storage = engine(OTHER, true);
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        storage.write(key("x"), "9");
        assertEquals("9", storage.read(key("x")));
        assertSame(master, FakeKeystore.key(MASTER));
        FakeKeystore.works();
        assertEquals("9", storage.read(key("x")));
        assertFalse(file(OTHER).contains(key("x")));
        aNewProcess();
        assertEquals("1", engine(FILE, true).read(key("a")));
        assertEquals("9", engine(OTHER, true).read(key("x")));
    }

    /** Each question whether it exists can get a wrong no, and then a new one is made. The library asks once for each of the two keys of the file. */
    @Test
    public void aMasterKeyThatIsThereIsNotAskedForAgain() throws Exception {
        aStoreWithAnEntry();
        FakeKeystore.askedWhetherThere = 0;
        engine(OTHER, true).write(key("x"), "9");
        assertEquals(2, FakeKeystore.askedWhetherThere);
    }

    /** Preferences of the app that a crash left with their second copy only, and a store that the app made without the plugin. */
    @Test
    public void everyFileOfTheAppCounts() throws Exception {
        aStoreWithAnEntry();
        final File folder = new File(context.getDataDir(), "shared_prefs");
        onDisk(FILE);
        assertTrue(new File(folder, FILE + ".xml").renameTo(new File(folder, "of_the_app.xml.bak")));
        final Object master = FakeKeystore.key(MASTER);
        FakeKeystore.fails(MASTER, FakeKeystore.FOREVER);
        engine(OTHER, true).write(key("x"), "9");
        assertSame(master, FakeKeystore.key(MASTER));
        assertNotNull(master);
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

    /** The answer, or the code of the error. */
    private static Object ask(FlutterSecureStoragePlugin plugin, String method, Map<String, Object> options) throws Exception {
        final Map<String, Object> arguments = new HashMap<>();
        arguments.put("key", "a");
        arguments.put("value", "2");
        arguments.put("options", options);
        final AtomicReference<Object> answer = new AtomicReference<>();
        final CountDownLatch answered = new CountDownLatch(1);
        plugin.onMethodCall(new MethodCall(method, arguments), new MethodChannel.Result() {
            @Override
            public void success(Object value) {
                answer.set(value);
                answered.countDown();
            }

            @Override
            public void error(String code, String message, Object details) {
                answer.set(code);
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
