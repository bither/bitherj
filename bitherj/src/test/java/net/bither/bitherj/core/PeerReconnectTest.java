package net.bither.bitherj.core;

import net.bither.bitherj.AbstractApp;
import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.ISetting;
import net.bither.bitherj.NotificationService;
import net.bither.bitherj.api.http.HttpException;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IAddressProvider;
import net.bither.bitherj.db.IBlockProvider;
import net.bither.bitherj.db.IHDAccountProvider;
import net.bither.bitherj.db.IPeerProvider;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.db.imp.AbstractBlockProvider;
import net.bither.bitherj.db.imp.AbstractPeerProvider;
import net.bither.bitherj.db.imp.base.IDb;
import net.bither.bitherj.message.GetBlocksMessage;
import net.bither.bitherj.message.GetDataMessage;
import net.bither.bitherj.message.GetHeadersMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.NotFoundMessage;
import net.bither.bitherj.utils.HDAccountUtils;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.Utils;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

/** Drive the real manager without DNS, sockets or wall-clock sleeps. */
public class PeerReconnectTest {
    private final ISetting savedSetting = AbstractApp.bitherjSetting;
    private final NotificationService savedNotifications = AbstractApp.notificationService;
    private final IBlockProvider savedBlocks = AbstractDb.blockProvider;
    private final Tasks tasks = new Tasks();
    private final RetryClock clock = new RetryClock();
    private RetryClock syncClock;
    private final List<Tx> received = new ArrayList<>();
    private final List<Boolean> connectionChanges = new ArrayList<>();
    private final List<Boolean> restoreResults = new ArrayList<>();
    private final ArrayDeque<Block> candidates = new ArrayDeque<>();
    private Exception recoveryFailure = new java.net.SocketTimeoutException("SPV request timed out");
    private PeerManager manager;
    private Peer result;
    private int lookups;
    private long now;
    private long localHeight;
    private HeaderWallet wallet;
    private Block savedTip;

    private static class Tasks extends PeerManager.PeerManagerExecutorService {
        final ArrayDeque<Runnable> queue = new ArrayDeque<Runnable>();

        @Override public void execute(Runnable task) { queue.add(task); }

        void drain() throws Exception {
            int remaining = 100;
            while (!queue.isEmpty()) {
                assertTrue("unbounded reconnect loop", remaining-- > 0);
                Runnable task = queue.remove();
                task.run();
                if (task instanceof Future) ((Future<?>) task).get();
            }
        }
    }

    private static class RetryClock extends Timer {
        TimerTask retry;
        long delay;
        int scheduled;

        RetryClock() { super(true); }

        @Override public void schedule(TimerTask task, long delay) {
            this.retry = task;
            this.delay = delay;
            scheduled++;
        }
    }

    private static class SocketPeer extends Peer {
        int failures;
        int connections;
        int announcements;
        Message reply;
        SocketPeer() throws Exception { this(1); }
        SocketPeer(int id) throws Exception { super(InetAddress.getByAddress(new byte[]{127, 0, 0, (byte) id})); }
        @Override public void connect() { state = State.Connecting; }
        @Override public void disconnect() { state = State.Disconnected; }
        @Override public void connectSucceed() { connections++; }
        @Override public void connectFail() { failures++; }
        @Override public void connectError() { failures++; }
        @Override public void sendInvMessageWithTxHash(Sha256Hash hash) { announcements++; }
        @Override public void sendMessage(Message message) { reply = message; }
        @Override int compareChainWork(Peer other) { return 0; }
    }

    @Before public void setUp() {
        AbstractApp.bitherjSetting = new TestImplAbstractApp().initSetting();
        AbstractApp.notificationService = (NotificationService) Proxy.newProxyInstance(
                NotificationService.class.getClassLoader(), new Class[]{NotificationService.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("sendConnectedChangeBroadcast")) {
                        connectionChanges.add((Boolean) args[1]);
                    } else if (method.getName().equals("sendBroadcastGetSpvBlockComplete")) {
                        restoreResults.add((Boolean) args[0]);
                    } else if (method.getName().equals("sendBroadcastSyncSPVFinished") && (Boolean) args[0]) {
                        AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(true);
                    }
                    return null;
                });
        manager = newManager(Collections.<Tx>emptyList());
    }

    private PeerManager newManager(List<Tx> pending) {
        return new PeerManager(tasks, clock, pending) {
            @Override public long getLastBlockHeight() { return localHeight; }
            @Override Callable<Block> newRecoveryCandidates(int height) {
                return () -> {
                    if (candidates.isEmpty()) throw recoveryFailure;
                    return candidates.remove();
                };
            }
            @Override boolean registerTx(Tx tx, Tx.TxNotificationType type, boolean confirmed) {
                if (type == Tx.TxNotificationType.txReceive) received.add(tx);
                return false;
            }
            @Override long nanoTime() { return now; }
            @Override Set<Peer> bestPeers() {
                lookups++;
                return result == null ? Collections.<Peer>emptySet() : Collections.singleton(result);
            }
        };
    }

    @After public void tearDown() throws Exception {
        manager.stop();
        tasks.drain();
        clock.cancel();
        tasks.shutdownNow();
        if (wallet != null) BlockChain.getInstance().lastBlock = savedTip;
        AbstractApp.bitherjSetting = savedSetting;
        AbstractApp.notificationService = savedNotifications;
        AbstractDb.blockProvider = savedBlocks;
    }

    private static class SingleBlockWallet extends AbstractBlockProvider {
        Block seed = MainnetHeadersTest.periodStart();
        int count = 1;
        boolean hasConfirmedTx;

        SingleBlockWallet() { seed.setMain(true); }
        public void cleanOldBlock() {}
        public Block getLastBlock() { return seed; }
        public Block getLastOrphanBlock() { return null; }
        public int getBlockCount() { return count; }
        public Block getMainChainBlockByHeight(int height) { return height == seed.getBlockNo() ? seed : null; }
        public void replaceInitialBlock(Block original, Block verified) {
            if (hasConfirmedTx) return;
            assertArrayEquals(seed.getBlockHash(), original.getBlockHash());
            seed = verified.cloneAsHeader();
            seed.setMain(true);
        }
        public IDb getReadDb() { throw new AssertionError(); }
        public IDb getWriteDb() { throw new AssertionError(); }
    }

    private static class HeaderWallet extends MainnetHeadersTest.Wallet {
        Block last;

        HeaderWallet() {
            start = MainnetHeadersTest.periodStart();
            start.setMain(true);
            last = start;
        }
        public void cleanOldBlock() {}
        public Block getLastBlock() { return last; }
        public Block getLastOrphanBlock() { return null; }
        public int getBlockCount() { return last.getBlockNo() - height + 1; }
        public Block getMainChainBlock(byte[] hash) { return getBlock(hash); }
        public Block getBlock(byte[] hash) {
            for (Block block : Arrays.asList(start, first, tip)) {
                if (block.getBlockNo() <= last.getBlockNo() && Arrays.equals(hash, block.getBlockHash()))
                    return block;
            }
            return null;
        }
        public void addBlock(Block block) { addBlocks(Collections.singletonList(block)); }
        public void addBlocks(List<Block> blocks) {
            writes += blocks.size();
            last = blocks.get(blocks.size() - 1);
        }
    }

    private SocketPeer startHeaderDownload() throws Exception {
        return startDownload(false);
    }

    private SocketPeer startDownload(boolean spvDone) throws Exception {
        AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(spvDone);
        AbstractDb.blockProvider = wallet = new HeaderWallet();
        savedTip = BlockChain.getInstance().lastBlock;
        BlockChain.getInstance().lastBlock = wallet.start;
        manager = new PeerManager(tasks, clock, Collections.<Tx>emptyList()) {
            @Override long nanoTime() { return now; }
            @Override Timer newSyncTimer() {
                syncClock = new RetryClock();
                return syncClock;
            }
            @Override Set<Peer> bestPeers() { return Collections.singleton(result); }
            @Override public BloomFilter bloomFilterForPeer(Peer peer) { return null; }
        };
        SocketPeer active = connectHeaderPeer(1);
        assertSame(active, manager.getDownloadingPeer());
        assertTrue(spvDone ? active.reply instanceof GetBlocksMessage : active.reply instanceof GetHeadersMessage);
        return active;
    }

    private SocketPeer connectHeaderPeer(int id) throws Exception {
        SocketPeer peer = new SocketPeer(id);
        result = peer;
        if (manager.isRunning()) manager.requestReconnectNow();
        else manager.start();
        tasks.drain();
        MainnetHeaders proof = new MainnetHeaders(wallet.start);
        for (Block block : Arrays.asList(wallet.start, wallet.first, wallet.tip)) proof.append(block);
        Field pending = Peer.class.getDeclaredField("pendingHeaders");
        pending.setAccessible(true);
        pending.set(peer, proof);
        assertTrue(peer.finishHeaderCheck(proof));
        peer.state = Peer.State.Connected;
        manager.peerConnected(peer);
        tasks.drain();
        return peer;
    }

    private void relayHeaders(SocketPeer peer, Block... blocks) throws Exception {
        peer.reply = null;
        manager.relayedBlockHeadersForMainChain(peer, Arrays.asList(blocks));
        tasks.drain();
    }

    @Test public void repeatedKnownHeadersRetryFromWalletTipThenSwitchWithoutExcludingPeer() throws Exception {
        SocketPeer active = startHeaderDownload();
        SocketPeer standby = connectHeaderPeer(2);
        relayHeaders(active, wallet.first);
        relayHeaders(active, wallet.start);
        assertArrayEquals(wallet.first.getBlockHash(), ((GetHeadersMessage) active.reply).getLocator().get(0));
        relayHeaders(active, wallet.first);
        assertEquals(Peer.State.Disconnected, active.state);
        assertNull(active.reply);
        manager.peerDisconnected(active, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertSame(standby, manager.getDownloadingPeer());
        Peer replacement = new SocketPeer(1);
        assertEquals(Collections.singletonList(replacement), acceptedPeers(standby, replacement));
        relayHeaders(standby, wallet.first);
        assertTrue(standby.reply instanceof GetHeadersMessage);
        relayHeaders(standby, wallet.first, wallet.tip);
        assertEquals(2, wallet.writes);
        assertFalse(standby.getSynchronising());
    }

    @Test public void knownStandbyHeadersCannotConsumeOrResetDownloadRetry() throws Exception {
        SocketPeer active = startHeaderDownload();
        SocketPeer standby = connectHeaderPeer(2);
        relayHeaders(standby, wallet.start);
        assertNull(standby.reply);
        relayHeaders(active, wallet.start);
        assertTrue(active.reply instanceof GetHeadersMessage);
        relayHeaders(standby, wallet.start);
        assertNull(standby.reply);
        assertEquals(Peer.State.Connected, standby.state);
        relayHeaders(active, wallet.start);
        assertEquals(Peer.State.Disconnected, active.state);
        assertEquals(0, wallet.writes);
    }

    @Test public void restartedHeaderDownloadGetsOneRetryEvenAtTheSameAddress() throws Exception {
        SocketPeer old = startHeaderDownload();
        relayHeaders(old, wallet.start);
        manager.stop();
        SocketPeer current = connectHeaderPeer(1);
        assertSame(current, manager.getDownloadingPeer());
        relayHeaders(old, wallet.start);
        relayHeaders(current, wallet.start);
        assertTrue(current.reply instanceof GetHeadersMessage);
        relayHeaders(current, wallet.start);
        assertEquals(Peer.State.Disconnected, current.state);
        assertNull(current.reply);
    }

    @Test public void overlappingHeadersAdvanceAndAllowAnotherRetryUntilCaughtUp() throws Exception {
        SocketPeer active = startHeaderDownload();
        relayHeaders(active, wallet.start);
        relayHeaders(active, wallet.start, wallet.first);
        assertEquals(wallet.height + 1, manager.getLastBlockHeight());
        assertTrue(active.reply instanceof GetHeadersMessage);
        relayHeaders(active, wallet.first);
        assertTrue(active.reply instanceof GetHeadersMessage);
        relayHeaders(active, wallet.tip);
        assertEquals(2, wallet.writes);
        assertFalse(active.getSynchronising());
        assertTrue(manager.doneSyncFromSPV());
        relayHeaders(active, wallet.tip);
        assertNull(active.reply);
        assertEquals(Peer.State.Connected, active.state);
    }

    @Test public void knownHeadersAndPeerAnnouncementsDoNotExtendHeaderTimeout() throws Exception {
        SocketPeer active = startHeaderDownload();
        now += TimeUnit.MILLISECONDS.toNanos(BitherjSettings.PROTOCOL_TIMEOUT);
        relayHeaders(active, wallet.first);
        syncClock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Connected, active.state);
        now += TimeUnit.MILLISECONDS.toNanos(BitherjSettings.PROTOCOL_TIMEOUT);
        relayHeaders(active, wallet.first);
        acceptedPeers(active, new SocketPeer(2));
        syncClock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, active.state);
    }

    @Test public void singleFilteredBlockResetsHeaderTimeoutAndRetry() throws Exception {
        checkFilteredBlockProgress(false);
    }

    @Test public void batchedFilteredBlockResetsHeaderTimeoutAndRetry() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = (ITxProvider) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class[]{ITxProvider.class}, (proxy, method, args) -> {
                        assertEquals("confirmTx", method.getName());
                        return null;
                    });
            checkFilteredBlockProgress(true);
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    private void checkFilteredBlockProgress(boolean batch) throws Exception {
        SocketPeer active = startHeaderDownload();
        relayHeaders(active, wallet.start); // Use the first retry before the wallet advances.
        now += TimeUnit.MILLISECONDS.toNanos(BitherjSettings.PROTOCOL_TIMEOUT - 1000);
        wallet.first.setTxHashes(Collections.<byte[]>emptyList());
        Runnable relay = batch ? () -> manager.relayedBlocks(active, Collections.singletonList(wallet.first))
                : () -> manager.relayedBlock(active, wallet.first);
        relay.run();
        tasks.drain();
        assertEquals(wallet.height + 1, manager.getLastBlockHeight());
        now += TimeUnit.SECONDS.toNanos(1);
        syncClock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Connected, active.state);
        assertEquals(BitherjSettings.PROTOCOL_TIMEOUT - 1000, syncClock.delay);
        relayHeaders(active, wallet.first);
        assertTrue(active.reply instanceof GetHeadersMessage);
        relay.run(); // Replaying the same filtered block must not grant another retry.
        tasks.drain();
        assertEquals(1, wallet.writes);
        relayHeaders(active, wallet.first);
        assertEquals(Peer.State.Disconnected, active.state);
    }

    @Test public void queuedHeadersAdvanceBeforeTheTimeoutChecksProgress() throws Exception {
        SocketPeer active = startHeaderDownload();
        manager.relayedBlockHeadersForMainChain(active, Collections.singletonList(wallet.first));
        now += TimeUnit.MILLISECONDS.toNanos(BitherjSettings.PROTOCOL_TIMEOUT);
        TimerTask expired = syncClock.retry;
        expired.run();
        tasks.drain();
        assertEquals(wallet.height + 1, manager.getLastBlockHeight());
        assertEquals(Peer.State.Connected, active.state);
        assertNotSame(expired, syncClock.retry);
    }

    @Test public void staleSyncTimeoutCannotDisconnectReplacementAtSameAddress() throws Exception {
        startHeaderDownload();
        TimerTask stale = syncClock.retry;
        manager.stop();
        SocketPeer current = connectHeaderPeer(1);
        TimerTask pending = syncClock.retry;
        now += TimeUnit.MILLISECONDS.toNanos(BitherjSettings.PROTOCOL_TIMEOUT);
        stale.run();
        tasks.drain();
        assertEquals(Peer.State.Connected, current.state);
        assertSame(pending, syncClock.retry);
        pending.run();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, current.state);
    }

    @Test public void lateHeadersAfterSpvCountAsActivityOnArrivalWithoutAdvancingWallet() throws Exception {
        SocketPeer active = startDownload(true);
        Field lastRelay = PeerManager.class.getDeclaredField("lastRelayTime");
        lastRelay.setAccessible(true);
        lastRelay.setLong(manager, 0);
        // The timeout is queued first, but the response arrives before the worker runs.
        syncClock.retry.run();
        manager.relayedBlockHeadersForMainChain(active, Collections.singletonList(wallet.first));
        tasks.drain();
        assertEquals(Peer.State.Connected, active.state);
        assertEquals(wallet.height, manager.getLastBlockHeight());
        assertTrue(active.getSynchronising());
    }

    @Test public void bloomFilterKeepsDownloadPeerDuringDisconnect() throws Exception {
        ITxProvider transactions = AbstractDb.txProvider;
        IAddressProvider addresses = AbstractDb.addressProvider;
        IHDAccountProvider accounts = AbstractDb.hdAccountProvider;
        boolean ready = AbstractApp.addressIsReady;
        Object emptyWallet = Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{ITxProvider.class, IAddressProvider.class, IHDAccountProvider.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getOuts": case "getAddresses": case "getHDSeeds": case "getHDAccountSeeds":
                            return Collections.emptyList();
                        case "getAliases": case "getVanitylens": return Collections.emptyMap();
                        default: throw new AssertionError(method);
                    }
                });
        ExecutorService worker = Executors.newSingleThreadExecutor();
        class DownloadPeer extends SocketPeer {
            int readsUntilDisconnect;

            DownloadPeer() throws Exception {}

            @Override public long getVersionLastBlockHeight() {
                if (readsUntilDisconnect > 0 && --readsUntilDisconnect == 0) {
                    // Clear the peer between the near-tip check and the false-positive rate calculation.
                    disconnect();
                    manager.peerDisconnected(this, Peer.DisconnectReason.Normal);
                    try {
                        worker.submit(() -> {
                            tasks.drain();
                            return null;
                        }).get(3, TimeUnit.SECONDS);
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    }
                }
                return super.getVersionLastBlockHeight();
            }
        }
        try {
            AbstractDb.txProvider = (ITxProvider) emptyWallet;
            AbstractDb.addressProvider = (IAddressProvider) emptyWallet;
            AbstractDb.hdAccountProvider = (IHDAccountProvider) emptyWallet;

            DownloadPeer peer = new DownloadPeer();
            result = peer;
            manager.start();
            tasks.drain();
            peer.state = Peer.State.Connected;
            localHeight = 100;
            peer.versionLastBlockHeight = 500;
            Field download = PeerManager.class.getDeclaredField("downloadingPeer");
            download.setAccessible(true);
            download.set(manager, peer);

            byte[] expected = manager.bloomFilterForPeer(peer).bitcoinSerialize();
            manager.requestBloomFilterRecalculate();
            peer.readsUntilDisconnect = 2;
            assertArrayEquals(expected, manager.bloomFilterForPeer(peer).bitcoinSerialize());
            assertNull(manager.getDownloadingPeer());
        } finally {
            worker.shutdownNow();
            AbstractDb.txProvider = transactions;
            AbstractDb.addressProvider = addresses;
            AbstractDb.hdAccountProvider = accounts;
            AbstractApp.addressIsReady = ready;
        }
    }

    @Test public void recheckRequiresTwoDistinctPeersAndNoHealthyConnection() throws Exception {
        SingleBlockWallet db = new SingleBlockWallet();
        AbstractDb.blockProvider = db;
        result = new SocketPeer(3);
        manager.start();
        tasks.drain();
        SocketPeer one = new SocketPeer(1), two = new SocketPeer(2);
        one.suggestedHeight = two.suggestedHeight = db.seed.getBlockNo() + 2016;
        assertFalse(manager.shouldCheckInitialHeight(one));
        assertFalse(manager.shouldCheckInitialHeight(two));
        AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(false);
        assertFalse(manager.shouldCheckInitialHeight(one));
        assertFalse(manager.shouldCheckInitialHeight(one));
        assertTrue(manager.shouldCheckInitialHeight(two));
        assertFalse(manager.shouldCheckInitialHeight(two));
        now += TimeUnit.MINUTES.toNanos(1);
        result.state = Peer.State.Connected;
        assertFalse(manager.shouldCheckInitialHeight(two));
        result.state = Peer.State.Connecting;
        db.count = 2;
        assertFalse(manager.shouldCheckInitialHeight(two));
        db.count = 1;
        assertTrue(manager.shouldCheckInitialHeight(two));
        AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(true);
        one.suggestedHeight = two.suggestedHeight = db.seed.getBlockNo();
        now += TimeUnit.MINUTES.toNanos(1);
        assertFalse(manager.shouldCheckInitialHeight(one));
        assertTrue(manager.shouldCheckInitialHeight(two));
    }

    @Test public void heightCorrectionPreservesCompletedAndChangedWallets() {
        SingleBlockWallet db = new SingleBlockWallet();
        AbstractDb.blockProvider = db;
        BlockChain chain = new BlockChain();
        Block original = db.seed;
        Block corrected = original.cloneAsHeader();
        corrected.setBlockNo(original.getBlockNo() - 2016);
        assertFalse(chain.correctInitialBlock(original, corrected, true));
        db.count = 2;
        assertFalse(chain.correctInitialBlock(original, corrected, false));
        db.count = 1;
        db.hasConfirmedTx = true;
        assertFalse(chain.correctInitialBlock(original, corrected, false));
        assertSame(original, chain.getLastBlock());
        db.hasConfirmedTx = false;
        assertTrue(chain.correctInitialBlock(original, corrected, false));
        assertEquals(corrected.getBlockNo(), chain.getLastBlock().getBlockNo());
        assertFalse(chain.correctInitialBlock(original, corrected, false));
    }

    @Test public void completedWalletRejectsAHeaderWithADifferentParentAtTheSameHeight() throws Exception {
        SingleBlockWallet db = new SingleBlockWallet();
        AbstractDb.blockProvider = db;
        BlockChain chain = new BlockChain();
        Block original = db.seed;
        Block other = new Block(Utils.hexStringToByteArray(MainnetHeadersTest.FIRST));
        other.setBlockNo(original.getBlockNo());
        assertFalse(chain.correctInitialBlock(original, other, true));
        assertSame(original, db.seed);
        assertTrue(chain.correctInitialBlock(original, other, false));
        assertArrayEquals(other.getBlockHash(), chain.getLastBlock().getBlockHash());
    }

    @Test public void correctionRequiresALiveProofAndDiscardsOldHandshakes() throws Exception {
        SingleBlockWallet db = new SingleBlockWallet();
        AbstractDb.blockProvider = db;
        AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(false);
        BlockChain chain = BlockChain.getInstance();
        Block saved = chain.lastBlock;
        Block correct = db.seed.cloneAsHeader();
        db.seed.setBlockNo(correct.getBlockNo() - 2016);
        chain.lastBlock = db.seed;
        try {
            Peer old = result = new SocketPeer(1);
            manager.start();
            tasks.drain();
            old.initialCheck = new MainnetHeaders(correct);
            MainnetHeaders proof = old.initialCheck.restart();
            proof.append(correct);
            manager.verifyRestoredHeaders(old, proof);
            manager.stop();
            Peer current = result = new SocketPeer(2);
            manager.start();
            tasks.drain();
            assertEquals(correct.getBlockNo() - 2016, db.seed.getBlockNo());
            assertEquals(-1, manager.getVerifiedSyncHeight());
            current.initialCheck = new MainnetHeaders(correct);
            result = new SocketPeer(3);
            manager.verifyRestoredHeaders(current, proof);
            tasks.drain();
            assertEquals(correct.getBlockNo(), chain.lastBlock.getBlockNo());
            assertSame(db.seed, chain.lastBlock);
            assertEquals(Peer.State.Disconnected, current.state);
            assertEquals(Peer.State.Connecting, result.state);
            assertEquals(-1, manager.getVerifiedSyncHeight());
        } finally {
            chain.lastBlock = saved;
        }
    }

    @Test public void incompleteWalletStopsOnceAndCanRetryAfterRecovery() throws Exception {
        MainnetHeadersTest.Wallet db = new MainnetHeadersTest.Wallet();
        db.missingFirst = true;
        AbstractDb.blockProvider = db;
        AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
        manager.start();
        tasks.drain();
        assertFalse(manager.isRunning());
        assertNull(manager.cachedHeaders());
        assertEquals(0, lookups);
        assertEquals(0, clock.scheduled);
        assertEquals(Collections.singletonList(false), restoreResults);
        db.start = MainnetHeadersTest.periodStart();
        db.start.setMain(true);
        result = new SocketPeer();
        manager.start();
        tasks.drain();
        assertEquals(1, lookups);
        assertTrue(manager.cachedHeaders().needsReplay());
        assertEquals(Collections.singletonList(false), restoreResults);
    }

    @Test public void initializedWalletRetriesTemporaryRecoveryFailuresWithoutRestart() throws Exception {
        MainnetHeadersTest.Wallet db = new MainnetHeadersTest.Wallet();
        db.missingFirst = true;
        AbstractDb.blockProvider = db;
        manager.start();
        tasks.drain();
        assertTrue(manager.isRunning());
        assertEquals(5000, clock.delay);
        assertEquals(0, lookups);

        Block wrong = db.first.cloneAsHeader();
        wrong.setBlockNo(db.height);
        candidates.add(wrong);
        Peer first = result = new SocketPeer();
        clock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Connecting, first.state);

        // A failed source switch must not leave the rejected proof cached.
        recoveryFailure = new HttpException(503);
        first.rejectedReplay = true;
        first.disconnect();
        manager.peerDisconnected(first, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertNull(manager.cachedHeaders());
        assertEquals(10000, clock.delay);
        assertEquals(1, lookups);

        candidates.add(MainnetHeadersTest.periodStart());
        result = new SocketPeer(2);
        clock.retry.run();
        tasks.drain();
        assertEquals(2, lookups);
        assertEquals(Peer.State.Connecting, result.state);
        assertTrue(manager.cachedHeaders().needsReplay());
        assertArrayEquals(MainnetHeadersTest.periodStart().getBlockHash(), manager.cachedHeaders().anchor().getBlockHash());
        assertEquals(-1, manager.getVerifiedSyncHeight());
        assertTrue(restoreResults.isEmpty());
        assertEquals(0, db.writes);
    }

    @Test public void initializedWalletDoesNotRetryInvalidLocalHistory() throws Exception {
        MainnetHeadersTest.Wallet db = new MainnetHeadersTest.Wallet();
        db.tip.setBlockTime(db.tip.getBlockTime() + 1);
        AbstractDb.blockProvider = db;
        manager.start();
        tasks.drain();
        assertFalse(manager.isRunning());
        assertEquals(0, clock.scheduled);
        assertEquals(Collections.singletonList(false), restoreResults);
    }

    @Test public void advanceRecoverySourceOnlyAfterPendingHandshakesFinish() throws Exception {
        MainnetHeadersTest.Wallet db = new MainnetHeadersTest.Wallet();
        db.missingFirst = true;
        AbstractDb.blockProvider = db;
        Block wrong = db.first.cloneAsHeader();
        wrong.setBlockNo(db.height);
        candidates.add(wrong);
        candidates.add(MainnetHeadersTest.periodStart());
        Peer one = result = new SocketPeer(1);
        manager.start();
        tasks.drain();
        Peer two = result = new SocketPeer(2);
        manager.requestReconnectNow();
        tasks.drain();
        assertEquals(2, manager.getConnectedPeers().size());
        one.rejectedReplay = true;
        one.disconnect();
        manager.peerDisconnected(one, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(1, candidates.size());
        result = new SocketPeer(3);
        two.disconnect();
        manager.peerDisconnected(two, Peer.DisconnectReason.Timeout);
        tasks.drain();
        assertTrue(candidates.isEmpty());
        assertArrayEquals(MainnetHeadersTest.periodStart().getBlockHash(), manager.cachedHeaders().anchor().getBlockHash());
        assertTrue(manager.cachedHeaders().needsReplay());
        assertEquals(0, db.writes);
        assertEquals(-1, manager.getVerifiedSyncHeight());
        assertTrue(restoreResults.isEmpty());
    }

    @Test public void timeoutPreservesCandidateAndExhaustionAllowsFreshRetry() throws Exception {
        MainnetHeadersTest.Wallet db = new MainnetHeadersTest.Wallet();
        db.missingFirst = true;
        AbstractDb.blockProvider = db;
        AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
        candidates.add(MainnetHeadersTest.periodStart());
        Peer one = result = new SocketPeer(1);
        manager.start();
        tasks.drain();
        MainnetHeaders original = manager.cachedHeaders();
        Peer two = result = new SocketPeer(2);
        one.disconnect();
        manager.peerDisconnected(one, Peer.DisconnectReason.Timeout);
        tasks.drain();
        assertSame(original, manager.cachedHeaders());
        assertTrue(restoreResults.isEmpty());
        two.rejectedReplay = true;
        two.disconnect();
        manager.peerDisconnected(two, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertFalse(manager.isRunning());
        assertNull(manager.cachedHeaders());
        assertEquals(Collections.singletonList(false), restoreResults);
        assertEquals(0, db.writes);
        candidates.add(MainnetHeadersTest.periodStart());
        result = new SocketPeer(3);
        manager.start();
        tasks.drain();
        assertTrue(manager.cachedHeaders().needsReplay());
        assertNotSame(original, manager.cachedHeaders());
    }

    @Test public void temporaryDnsFailureRecoversWithoutRestartOrClearingPeers() throws Exception {
        manager.start();
        tasks.drain();
        assertTrue(manager.isRunning());
        assertFalse(manager.isConnected());
        assertEquals(1, lookups);
        assertEquals(5000, clock.delay);
        result = new SocketPeer();
        clock.retry.run();
        tasks.drain();
        assertEquals(2, lookups);
        assertSame(result, manager.getConnectedPeers().get(0));
        assertEquals(Peer.State.Connecting, result.state);
        assertEquals(-1, manager.getVerifiedSyncHeight());
    }

    @Test public void repeatedDnsFailuresBackOffAndStopCancelsPendingRetry() throws Exception {
        manager.start();
        for (long delay : new long[]{5000, 10000, 20000, 40000, 60000, 60000}) {
            tasks.drain();
            assertEquals(delay, clock.delay);
            clock.retry.run();
        }
        manager.stop();
        manager.requestReconnectNow();
        tasks.drain();
        assertFalse(manager.isRunning());
        assertEquals(6, lookups);
        assertEquals(6, clock.scheduled);
    }

    @Test public void returningToForegroundExpeditesOnlyOneRetry() throws Exception {
        manager.start();
        tasks.drain();
        TimerTask stale = clock.retry;
        result = new SocketPeer();
        manager.notifyMaxConnectedPeerCountChange();
        manager.requestReconnectNow();
        manager.start();
        stale.run();
        tasks.drain();
        assertEquals(2, lookups);
        assertSame(result, manager.getConnectedPeers().get(0));
    }

    @Test(timeout = 5000) public void fullQueueAllowsLifecycleAndWorkerFollowUps() throws Exception {
        PeerManager.PeerManagerExecutorService executor = new PeerManager.PeerManagerExecutorService();
        PeerManager busy = new PeerManager(executor, clock, Collections.<Tx>emptyList()) {
            @Override Set<Peer> bestPeers() { return Collections.emptySet(); }
        };
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch followUp = new CountDownLatch(1);
        try {
            executor.submit(() -> {
                release.await();
                // Accepting a parent block can enqueue a previously deferred child.
                executor.submitRelay(followUp::countDown);
                return null;
            });
            for (int i = 0; i < 5000; i++) executor.execute(() -> {});
            busy.start();
            busy.notifyMaxConnectedPeerCountChange();
            busy.stop();
            release.countDown();
            assertTrue(followUp.await(3, TimeUnit.SECONDS));
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }

    @Test public void lateCloseCannotRemoveReplacementAtSameAddress() throws Exception {
        SocketPeer first = new SocketPeer();
        result = first;
        manager.start();
        tasks.drain();
        result = new SocketPeer();
        manager.peerDisconnected(first, Peer.DisconnectReason.Timeout);
        tasks.drain();
        assertTrue(manager.getConnectedPeers().isEmpty());
        assertEquals(5000, clock.delay);
        now += TimeUnit.MILLISECONDS.toNanos(clock.delay);
        clock.retry.run();
        tasks.drain();
        manager.peerDisconnected(first, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(1, first.failures);
        assertEquals(3, lookups);
        assertSame(result, manager.getConnectedPeers().get(0));
    }

    @Test public void failureLimitStartsCooldownInsteadOfGivingUp() throws Exception {
        result = new SocketPeer();
        manager.start();
        tasks.drain();
        for (int i = 0; i < 20; i++) {
            Peer failed = result;
            result = new SocketPeer(i + 2);
            manager.peerDisconnected(failed, Peer.DisconnectReason.NoneProtocol);
            tasks.drain();
        }
        assertTrue(manager.isRunning());
        assertTrue(manager.getConnectedPeers().isEmpty());
        assertEquals(1, clock.scheduled);
        clock.retry.run();
        tasks.drain();
        assertSame(result, manager.getConnectedPeers().get(0));
    }

    @Test public void stopWhileHandshakingDetachesSocketBeforeRestart() throws Exception {
        Peer first = result = new SocketPeer();
        manager.start();
        tasks.drain();
        manager.stop();
        result = new SocketPeer();
        manager.start();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, first.state);
        assertSame(result, manager.getConnectedPeers().get(0));
        manager.peerDisconnected(first, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(2, lookups);
    }

    @Test public void restartHidesOldHeightBeforeCleanupAndUntilNewVerification() throws Exception {
        manager.setOnlyBroadcasting(true); // Exercise target selection without a block database.
        SocketPeer first = new SocketPeer();
        result = first;
        manager.start();
        tasks.drain();
        first.state = Peer.State.Connected;
        first.versionLastBlockHeight = 100;
        manager.peerConnected(first);
        tasks.drain();
        assertEquals(100, manager.getVerifiedSyncHeight());

        manager.peerConnected(first); // An old handshake is still queued when the network changes.
        manager.stop();
        SocketPeer next = new SocketPeer();
        result = next;
        manager.start();
        assertFalse(manager.isConnected());
        assertEquals(-1, manager.getVerifiedSyncHeight());
        tasks.drain();
        assertEquals(1, first.connections);
        assertFalse(manager.isConnected());
        assertEquals(-1, manager.getVerifiedSyncHeight());

        next.state = Peer.State.Connected;
        next.versionLastBlockHeight = 101;
        manager.peerConnected(next);
        tasks.drain();
        assertEquals(101, manager.getVerifiedSyncHeight());
    }

    private SocketPeer connect(int id) throws Exception {
        SocketPeer peer = new SocketPeer(id);
        result = peer;
        manager.setOnlyBroadcasting(true);
        if (manager.isRunning()) manager.requestReconnectNow();
        else manager.start();
        tasks.drain();
        peer.state = Peer.State.Connected;
        peer.versionLastBlockHeight = 100;
        manager.peerConnected(peer);
        tasks.drain();
        return peer;
    }

    private List<Peer> acceptedPeers(Peer source, Peer... peers) throws Exception {
        IPeerProvider saved = AbstractDb.peerProvider;
        List<Peer> accepted = new ArrayList<>();
        AbstractDb.peerProvider = new AbstractPeerProvider() {
            @Override public void addPeers(List<Peer> items) { accepted.addAll(items); }
            @Override public void cleanPeers() {}
            @Override public IDb getReadDb() { throw new AssertionError(); }
            @Override public IDb getWriteDb() { throw new AssertionError(); }
        };
        try {
            manager.relayedPeers(source, Arrays.asList(peers));
            tasks.drain();
            return accepted;
        } finally {
            AbstractDb.peerProvider = saved;
        }
    }

    @Test public void laggingPeerFilterKeepsOnlyItsOriginalAddressAcrossRestart() throws Exception {
        SingleBlockWallet db = new SingleBlockWallet() {
            @Override public Block getMainChainBlock(byte[] hash) {
                return Arrays.equals(hash, seed.getBlockHash()) ? seed : null;
            }
        };
        AbstractDb.blockProvider = db;
        AbstractApp.bitherjSetting.setDownloadSpvFinish(true);
        MainnetHeaders proof = new MainnetHeaders(db.seed);
        proof.append(db.seed);
        SocketPeer lagging = new SocketPeer(1) {
            @Override MainnetHeaders verifiedHeaders() { return proof; }
        };
        result = lagging;
        manager.start();
        tasks.drain();
        lagging.state = Peer.State.Connected;
        lagging.versionLastBlockHeight = db.seed.getBlockNo();
        localHeight = lagging.versionLastBlockHeight + 13;
        manager.peerConnected(lagging);
        tasks.drain();
        assertEquals(Peer.State.Disconnected, lagging.state);
        manager.stop();
        tasks.drain();

        // Filtering must not consult the discarded socket or its header proof.
        Peer other = new SocketPeer(3);
        lagging.setPeerAddress(other.getPeerAddress());
        localHeight = 0;
        SocketPeer source = connect(2);
        Peer sameIp = new SocketPeer(1);
        sameIp.setPeerPort(sameIp.getPeerPort() + 1);
        assertEquals(Collections.singletonList(other), acceptedPeers(source, sameIp, other));
    }

    @Test public void onlyTimeoutsAboveTheFailureLimitExcludeRelayedAddresses() throws Exception {
        SocketPeer source = connect(1);
        SocketPeer atLimit = connect(2), aboveLimit = connect(3), normal = connect(4);
        atLimit.setPeerConnectedCnt(6);
        aboveLimit.setPeerConnectedCnt(7);
        normal.setPeerConnectedCnt(7);
        result = null;
        manager.peerDisconnected(atLimit, Peer.DisconnectReason.Timeout);
        manager.peerDisconnected(aboveLimit, Peer.DisconnectReason.Timeout);
        manager.peerDisconnected(normal, Peer.DisconnectReason.Normal);
        tasks.drain();
        aboveLimit.setPeerAddress(normal.getPeerAddress());
        assertEquals(Arrays.asList(atLimit, normal),
                acceptedPeers(source, new SocketPeer(2), new SocketPeer(3), new SocketPeer(4)));
    }

    private Tx outgoing() {
        Tx tx = new Tx() {
            @Override public boolean isSigned() { return true; }
            @Override public void sawByPeer() { setSawByPeerCnt(getSawByPeerCnt() + 1); }
        };
        tx.setSource(1);
        tx.setTxHash(new byte[32]);
        return tx;
    }

    @Test public void pendingHandshakeCannotKeepWalletConnected() throws Exception {
        SocketPeer first = connect(1);
        result = new SocketPeer(2);
        manager.requestReconnectNow();
        tasks.drain();
        first.disconnect();
        manager.peerDisconnected(first, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(Peer.State.Connecting, result.state);
        assertFalse(manager.isConnected());
        assertEquals(-1, manager.getVerifiedSyncHeight());
        result.state = Peer.State.Connected;
        result.versionLastBlockHeight = 101;
        manager.peerConnected(result);
        tasks.drain();
        assertEquals(101, manager.getVerifiedSyncHeight());
        assertEquals(Arrays.asList(true, false, true), connectionChanges);
    }

    @Test public void verifiedStandbyKeepsWalletConnected() throws Exception {
        SocketPeer first = connect(1);
        connect(2);
        first.disconnect();
        manager.peerDisconnected(first, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(100, manager.getVerifiedSyncHeight());
        assertEquals(Collections.singletonList(true), connectionChanges);
    }

    @Test public void restartDropsQueuedAnnouncementButRebroadcastsPendingTx() throws Exception {
        SocketPeer first = connect(1);
        SocketPeer second = connect(2);
        manager.publishTransaction(outgoing());
        manager.stop();
        SocketPeer next = connect(1);
        assertEquals(0, first.announcements + second.announcements);
        assertEquals(0, clock.scheduled);
        assertEquals(1, next.announcements);
        assertEquals(100, manager.getVerifiedSyncHeight());
    }

    @Test public void expiredPublishCannotDisconnectReplacementOrCancelItsTimeout() throws Exception {
        connect(1);
        Tx tx = outgoing();
        manager.publishTransaction(tx);
        tasks.drain();
        TimerTask stale = clock.retry;
        assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, clock.delay);
        manager.stop();
        SocketPeer next = connect(1);
        manager.publishTransaction(tx);
        tasks.drain();
        stale.run(); // Simulate a timer callback racing with cancellation.
        tasks.drain();
        assertEquals(100, manager.getVerifiedSyncHeight());
        clock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, next.state);
    }

    @Test public void solePeerCanRequestPaymentBeforeAnnouncementExpires() throws Exception {
        requestAnnouncedPayment(false);
    }

    @Test public void witnessRequestReturnsPaymentAndCancelsAnnouncementTimeout() throws Exception {
        requestAnnouncedPayment(true);
    }

    private Tx payment(byte[]... scripts) {
        Tx tx = outgoing();
        for (int i = 0; i < scripts.length; i++) {
            In input = new In();
            input.setPrevTxHash(new byte[32]);
            input.setPrevOutSn(i);
            tx.addInput(input);
        }
        tx.addOutput(10000, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        tx.signWithSignatures(Arrays.asList(scripts));
        return tx;
    }

    private Message requestPayment(SocketPeer peer, byte[] hash, boolean witness) throws Exception {
        Field instance = PeerManager.class.getDeclaredField("instance");
        instance.setAccessible(true);
        Object saved = instance.get(null);
        try {
            instance.set(null, manager);
            peer.reply = null;
            GetDataMessage request = new GetDataMessage();
            request.addTransaction(hash, witness);
            peer.processMessage(new GetDataMessage(request.bitcoinSerialize()));
            tasks.drain();
            return peer.reply;
        } finally {
            instance.set(null, saved);
        }
    }

    private void requestAnnouncedPayment(boolean witness) throws Exception {
        SocketPeer only = connect(1);
        Tx tx = payment(witness ? HDAccountUtils.getRedeemScript(new byte[33]) : new byte[]{0x51});
        tx.setIsSegwitAddress(witness);
        if (witness) tx.setWitnesses(Collections.singletonList(new byte[]{1, 1, 42}));
        tx.setIsSigned(true);
        manager.publishTransaction(tx);
        tasks.drain();
        assertEquals(1, only.announcements);
        TimerTask expired = clock.retry;
        assertSame(tx, requestPayment(only, tx.getTxHash(), witness));
        Tx received = new Tx(only.reply.bitcoinSerialize());
        assertEquals(witness, received.isSegwitTx());
        assertArrayEquals(tx.getTxHash(), received.getTxHash());
        assertTrue(requestPayment(only, new byte[32], witness) instanceof NotFoundMessage);
        expired.run();
        tasks.drain();
        assertEquals(Peer.State.Connected, only.state);
        assertEquals(100, manager.getVerifiedSyncHeight());
    }

    @Test public void restoredPaymentsWithoutWitnessesAreNotAnnouncedOrServed() throws Exception {
        // The database restores scriptSigs, but neither the witness stacks nor the SegWit flag.
        byte[] redeem = HDAccountUtils.getRedeemScript(new byte[33]);
        Tx segwit = payment(redeem);
        Tx mixed = payment(new byte[]{0x51}, redeem);
        Tx nativeInput = payment(Arrays.copyOfRange(redeem, 1, redeem.length));
        Tx legacy = payment(new byte[]{0x51});
        manager = newManager(Arrays.asList(segwit, mixed, nativeInput, legacy));
        SocketPeer peer = connect(1);
        for (Tx tx : Arrays.asList(segwit, mixed, nativeInput)) {
            for (boolean witness : new boolean[]{true, false}) {
                Message reply = requestPayment(peer, tx.getTxHash(), witness);
                assertTrue(reply instanceof NotFoundMessage);
                assertArrayEquals(tx.getTxHash(), ((NotFoundMessage) reply).getItems().get(0).hash);
            }
            assertEquals(0, tx.getSawByPeerCnt());
        }
        assertEquals(1, peer.announcements);
        assertSame(legacy, requestPayment(peer, legacy.getTxHash(), true));
        assertEquals(1, legacy.getSawByPeerCnt());
        assertEquals(Peer.State.Connected, peer.state);
    }

    @Test public void completeMixedPaymentCanReplaceStrippedCopyAndSurviveReconnect() throws Exception {
        byte[] redeem = HDAccountUtils.getRedeemScript(new byte[33]);
        Tx stripped = payment(new byte[]{0x51}, redeem);
        manager = newManager(Collections.singletonList(stripped));
        SocketPeer peer = connect(1);
        assertEquals(0, peer.announcements);
        Tx full = payment(new byte[]{0x51}, redeem);
        full.setIsSegwitAddress(true);
        full.setWitnesses(Arrays.asList(new byte[]{0}, new byte[]{1, 1, 42}));
        full.setIsSigned(true);
        assertArrayEquals(stripped.getTxHash(), full.getTxHash());
        manager.publishTransaction(full);
        tasks.drain();
        assertSame(full, requestPayment(peer, full.getTxHash(), true));
        manager.stop();
        SocketPeer next = connect(2);
        assertEquals(1, next.announcements);
        Message reply = requestPayment(next, full.getTxHash(), true);
        assertArrayEquals(full.bitcoinSerialize(), reply.bitcoinSerialize());
        assertTrue(new Tx(reply.bitcoinSerialize()).isSegwitTx());
        assertEquals(0, stripped.getSawByPeerCnt());
    }

    @Test public void incompleteWitnessesCannotBePublishedOrStartATimeout() throws Exception {
        SocketPeer peer = connect(1);
        Tx tx = payment(HDAccountUtils.getRedeemScript(new byte[33]));
        tx.setIsSegwitAddress(true);
        tx.setIsSigned(true);
        for (byte[] stack : new byte[][]{null, {}, {0}}) {
            tx.setWitnesses(Collections.singletonList(stack));
            try {
                manager.publishTransaction(tx);
                fail("Missing witness accepted");
            } catch (PeerManager.PublishUnsignedTxException expected) {
                assertNull(manager.requestedTransaction(peer, tx.getTxHash()));
            }
        }
        tasks.drain();
        assertEquals(0, peer.announcements);
        assertEquals(0, clock.scheduled);
    }

    @Test public void requestCancelsAnnouncementWithoutConfirmingThePayment() throws Exception {
        SocketPeer first = connect(1);
        SocketPeer second = connect(2);
        Tx tx = outgoing();
        manager.publishTransaction(tx);
        tasks.drain();
        TimerTask stale = clock.retry;
        assertEquals(1, first.announcements);
        assertEquals(1, second.announcements);
        assertSame(tx, manager.requestedTransaction(first, tx.getTxHash()));
        stale.run(); // Already enqueued while the request is being processed.
        tasks.drain();
        assertEquals(Peer.State.Connected, first.state);
        assertEquals(Peer.State.Connected, second.state);
        assertSame(tx, manager.requestedTransaction(first, tx.getTxHash()));
        tasks.drain();
        assertEquals(1, tx.getSawByPeerCnt());
        tasks.execute(() -> manager.removeConfirmedTransactions(Collections.singletonList(tx.getTxHash())));
        tasks.drain();
        assertNull(manager.requestedTransaction(first, tx.getTxHash()));
    }

    @Test public void disconnectAfterRequestDoesNotTimeOutTheOtherPeer() throws Exception {
        SocketPeer remaining = connect(1);
        SocketPeer requester = connect(2);
        Tx tx = outgoing();
        manager.publishTransaction(tx);
        tasks.drain();
        TimerTask expired = clock.retry;
        assertSame(tx, manager.requestedTransaction(requester, tx.getTxHash()));
        // The socket state can change before the peer queue handles the request.
        requester.disconnect();
        manager.peerDisconnected(requester, Peer.DisconnectReason.Normal);
        tasks.drain();
        expired.run();
        tasks.drain();
        assertEquals(Peer.State.Connected, remaining.state);
        assertSame(tx, manager.requestedTransaction(remaining, tx.getTxHash()));
    }

    @Test public void laterPeerCannotCancelAnEarlierAnnouncement() throws Exception {
        SocketPeer original = connect(1);
        Tx tx = outgoing();
        manager.publishTransaction(tx);
        tasks.drain();
        TimerTask pending = clock.retry;
        SocketPeer later = connect(2);
        assertSame(tx, manager.requestedTransaction(later, tx.getTxHash()));
        tasks.drain();
        pending.run();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, original.state);
        assertEquals(Peer.State.Connected, later.state);
    }

    @Test public void confirmationCancelsOnlyItsOwnPublishTimeout() throws Exception {
        SocketPeer first = connect(1);
        SocketPeer second = connect(2);
        Tx confirmed = outgoing();
        manager.publishTransaction(confirmed);
        tasks.drain();
        TimerTask expired = clock.retry;
        Tx pending = outgoing();
        byte[] otherHash = new byte[32];
        otherHash[0] = 1;
        pending.setTxHash(otherHash);
        manager.publishTransaction(pending);
        tasks.drain();
        assertNotSame(expired, clock.retry);

        tasks.execute(() -> manager.removeConfirmedTransactions(Collections.singletonList(confirmed.getTxHash())));
        expired.run(); // Timer fired after the block was queued but before it was processed.
        tasks.drain();
        assertNull(manager.requestedTransaction(first, confirmed.getTxHash()));
        assertEquals(Peer.State.Connected, first.state);
        assertEquals(Peer.State.Connected, second.state);
        assertEquals(100, manager.getVerifiedSyncHeight());

        clock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, first.state);
        assertEquals(Peer.State.Disconnected, second.state);
    }

    @Test public void confirmationBeforeAnnouncementDoesNotStartANewTimeout() throws Exception {
        SocketPeer first = connect(1);
        SocketPeer second = connect(2);
        Tx tx = outgoing();
        tasks.execute(() -> manager.removeConfirmedTransactions(Collections.singletonList(tx.getTxHash())));
        manager.publishTransaction(tx);
        tasks.drain();
        assertEquals(0, first.announcements + second.announcements);
        assertEquals(0, clock.scheduled);
    }

    @Test public void publishTimeoutLeavesNewlyVerifiedSocketsAlone() throws Exception {
        SocketPeer active = connect(1);
        result = new SocketPeer(2);
        manager.requestReconnectNow();
        tasks.drain();
        manager.publishTransaction(outgoing());
        tasks.drain();
        result.state = Peer.State.Connected;
        result.versionLastBlockHeight = 100;
        manager.peerConnected(result);
        tasks.drain();
        clock.retry.run();
        tasks.drain();
        assertEquals(Peer.State.Disconnected, active.state);
        assertEquals(Peer.State.Connected, result.state);
    }

    @Test(expected = PeerManager.PublishUnsignedTxException.class)
    public void unsignedTransactionIsStillRejected() throws Exception {
        manager.publishTransaction(new Tx());
    }

    @Test public void stopDiscardsQueuedReceiptBeforeWalletRegistration() throws Exception {
        result = new SocketPeer();
        manager.start();
        tasks.drain();
        result.state = Peer.State.Connected;
        manager.relayedTransaction(result, new Tx(), false);
        manager.stop();
        tasks.drain();
        assertTrue(received.isEmpty());
    }

    @Test public void restartAcceptsOnlyReceiptsFromTheReplacementSocket() throws Exception {
        Peer old = result = new SocketPeer();
        manager.start();
        tasks.drain();
        old.state = Peer.State.Connected;
        manager.relayedTransaction(old, new Tx(), false);
        manager.stop();
        result = new SocketPeer(); // Same IP, different connection.
        manager.start();
        tasks.drain();
        assertTrue(received.isEmpty());

        result.state = Peer.State.Connected;
        Tx current = new Tx();
        manager.relayedTransaction(old, new Tx(), false);
        manager.relayedTransaction(result, current, false);
        tasks.drain();
        assertEquals(1, received.size());
        assertSame(current, received.get(0));
    }
}
