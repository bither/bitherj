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
import net.bither.bitherj.message.BitcoinSerializer;
import net.bither.bitherj.message.FilterAddMessage;
import net.bither.bitherj.message.GetBlocksMessage;
import net.bither.bitherj.message.GetDataMessage;
import net.bither.bitherj.message.GetHeadersMessage;
import net.bither.bitherj.message.HeadersMessage;
import net.bither.bitherj.message.MemoryPoolMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.NotFoundMessage;
import net.bither.bitherj.message.VersionAck;
import net.bither.bitherj.message.VersionMessage;
import net.bither.bitherj.utils.HDAccountUtils;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.Utils;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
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
    private final ITxProvider savedTxs = AbstractDb.txProvider;
    private final IAddressProvider savedAddresses = AbstractDb.addressProvider;
    private final IHDAccountProvider savedAccounts = AbstractDb.hdAccountProvider;
    private final boolean savedAddressReady = AbstractApp.addressIsReady;
    private final TestImplAbstractApp app = new TestImplAbstractApp();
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
    private MainnetHeadersTest.Wallet wallet;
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
        boolean disconnectedUnderPeerLock;
        Message reply;
        SocketPeer() throws Exception { this(1); }
        SocketPeer(int id) throws Exception { super(InetAddress.getByAddress(new byte[]{127, 0, 0, (byte) id})); }
        @Override public void connect() { state = State.Connecting; }
        @Override public void disconnect() {
            disconnectedUnderPeerLock = Thread.holdsLock(this);
            state = State.Disconnected;
        }
        @Override public void connectSucceed() { connections++; }
        @Override public void connectFail() { failures++; }
        @Override public void connectError() { failures++; }
        @Override boolean announceTransaction(Sha256Hash hash) {
            if (state != State.Connected) return false;
            announcements++;
            return true;
        }
        @Override public void sendMessage(Message message) { reply = message; }
        @Override int compareChainWork(Peer other) {
            return verifiedHeaders() == null || other.verifiedHeaders() == null ? 0 : super.compareChainWork(other);
        }
    }

    @Before public void setUp() {
        AbstractApp.bitherjSetting = app.initSetting();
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
        AbstractDb.txProvider = savedTxs;
        AbstractDb.addressProvider = savedAddresses;
        AbstractDb.hdAccountProvider = savedAccounts;
        AbstractApp.addressIsReady = savedAddressReady;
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
        initDownload(new HeaderWallet(), spvDone);
        SocketPeer active = connectHeaderPeer(1);
        assertSame(active, manager.getDownloadingPeer());
        assertEquals(spvDone ? GetBlocksMessage.class : GetHeadersMessage.class, active.reply.getClass());
        return active;
    }

    private void initDownload(MainnetHeadersTest.Wallet db, boolean spvDone) {
        AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(spvDone);
        AbstractDb.blockProvider = wallet = db;
        savedTip = BlockChain.getInstance().lastBlock;
        BlockChain.getInstance().lastBlock = db.getLastBlock();
        newDownloadManager();
    }

    private void newDownloadManager() {
        newDownloadManager(Collections.<Tx>emptyList());
    }

    private void newDownloadManager(List<Tx> pending) {
        manager = new PeerManager(tasks, clock, pending) {
            @Override long nanoTime() { return now; }
            @Override Timer newSyncTimer() {
                syncClock = new RetryClock();
                return syncClock;
            }
            @Override Set<Peer> bestPeers() { return Collections.singleton(result); }
            @Override public BloomFilter bloomFilterForPeer(Peer peer) { return null; }
        };
    }

    private SocketPeer connectPeer(int id, Block... headers) throws Exception {
        SocketPeer peer = new SocketPeer(id);
        result = peer;
        if (manager.isRunning()) manager.requestReconnectNow();
        else manager.start();
        tasks.drain();
        finishHandshake(peer, headers);
        return peer;
    }

    private void finishHandshake(Peer peer, Block... headers) throws Exception {
        MainnetHeaders proof = manager.cachedHeaders().restart();
        for (Block block : headers) proof.append(block);
        Field pending = Peer.class.getDeclaredField("pendingHeaders");
        pending.setAccessible(true);
        pending.set(peer, proof);
        Field instance = PeerManager.class.getDeclaredField("instance");
        instance.setAccessible(true);
        Object saved = instance.get(null);
        try {
            instance.set(null, manager);
            if (proof.needsReplay()) manager.verifyRestoredHeaders(peer, proof);
            else peer.finishInitialHeaders(proof);
            tasks.drain();
        } finally {
            instance.set(null, saved);
        }
    }

    private SocketPeer connectHeaderPeer(int id) throws Exception {
        return connectPeer(id, wallet.start, wallet.first, wallet.tip);
    }

    // Drive the initial handshake with the manager's clock, without scheduling real socket timeouts.
    private class CheckingPeer extends SocketPeer {
        int timeoutMillis;
        int timeoutChanges;

        CheckingPeer(int height) throws Exception {
            super(2);
            result = this;
            if (manager.isRunning()) manager.requestReconnectNow();
            else manager.start();
            tasks.drain();
            VersionMessage version = new VersionMessage(height);
            version.localServices = VersionMessage.NODE_NETWORK | VersionMessage.NODE_BLOOM;
            processMessage(version);
            receive(new VersionAck());
            assertTrue(checkingHeaders());
            assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, timeoutMillis);
        }

        @Override public void setSocketTimeout(int millis) {
            timeoutMillis = millis;
            timeoutChanges++;
        }

        void receive(Message message) throws Exception {
            Field instance = PeerManager.class.getDeclaredField("instance");
            instance.setAccessible(true);
            Object saved = instance.get(null);
            try {
                instance.set(null, manager);
                processMessage(message);
                tasks.drain();
            } finally {
                instance.set(null, saved);
            }
        }
    }

    @Test public void initialCheckAllowsOneRestartWithoutRenewingForRepeatedHeights() throws Exception {
        initDownload(new HeaderWallet(), false);
        CheckingPeer peer = new CheckingPeer(wallet.tip.getBlockNo());
        peer.receive(new HeadersMessage(wallet.start, wallet.first));
        int changes = peer.timeoutChanges;
        peer.receive(new HeadersMessage(wallet.start));
        peer.receive(new HeadersMessage(wallet.first));
        assertEquals(Peer.State.Connecting, peer.state);
        assertEquals(changes, peer.timeoutChanges);
        peer.receive(new HeadersMessage(wallet.start));
        assertEquals(Peer.State.Disconnected, peer.state);
        assertFalse(peer.disconnectedUnderPeerLock);
        assertNull(peer.verifiedHeaders());
        assertEquals(-1, manager.getVerifiedSyncHeight());
    }

    @Test public void legacyWalletEmptyProbeRetryDoesNotUseTheReorgRestartOrExtendTheTimeout() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        db.rows.tailMap(db.height, false).clear();
        db.rows.put(db.first.getBlockNo(), db.first);
        initDownload(db, false);
        AbstractApp.bitherjSetting.setMainnetResumeRecord(MainnetHeadersTest.LEGACY_RECORD);
        CheckingPeer peer = new CheckingPeer(wallet.tip.getBlockNo());
        Message firstRequest = peer.reply;
        int changes = peer.timeoutChanges;
        peer.receive(new HeadersMessage());
        assertTrue(peer.reply instanceof GetHeadersMessage);
        assertNotSame(firstRequest, peer.reply);
        assertEquals(changes, peer.timeoutChanges);
        peer.receive(new HeadersMessage(wallet.start, new MainnetHeadersTest.TestHeader(wallet.start, 42)));
        peer.receive(new HeadersMessage(wallet.start, wallet.first, wallet.tip));
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(wallet.tip.getBlockNo(), peer.getVersionLastBlockHeight());
        assertEquals(0, db.writes);
    }

    private Block[] headerBatch(Block previous, int size) {
        Block[] batch = new Block[size];
        for (int i = 0; i < batch.length; i++) {
            batch[i] = previous == null ? wallet.start : new MainnetHeadersTest.TestHeader(previous, i);
            // TestHeader needs the previous height to generate timestamps across difficulty periods.
            if (previous != null) batch[i].setBlockNo(previous.getBlockNo() + 1);
            previous = batch[i];
        }
        return batch;
    }

    @Test public void fullInitialBatchStillAcceptsAnEmptyEndOfChain() throws Exception {
        initDownload(new HeaderWallet(), false);
        Block[] batch = headerBatch(null, HeadersMessage.MAX_HEADERS);
        CheckingPeer peer = new CheckingPeer(wallet.height + batch.length - 1);
        now += TimeUnit.SECONDS.toNanos(20);
        peer.receive(new HeadersMessage(batch));
        assertEquals(Peer.State.Connecting, peer.state);
        assertTrue(peer.reply instanceof GetHeadersMessage);
        now += TimeUnit.SECONDS.toNanos(20);
        peer.receive(new HeadersMessage());
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(wallet.height + batch.length - 1, peer.getVersionLastBlockHeight());
    }

    @Test public void oldWalletWithoutResumeRecordCanVerifyFullBatchesBeyondFiveMinutes() throws Exception {
        checkInitialBatches(HeadersMessage.MAX_HEADERS);
    }

    @Test public void oldWalletCanVerifyShortBatchesBeyondFiveMinutes() throws Exception {
        checkInitialBatches(HeadersMessage.MAX_HEADERS / 2);
    }

    private void checkInitialBatches(int batchSize) throws Exception {
        initDownload(new HeaderWallet(), true);
        int target = wallet.height + 11 * batchSize;
        CheckingPeer peer = new CheckingPeer(target);
        Block tip = null;
        for (int i = 0; i < 11; i++) {
            Block[] batch = headerBatch(tip, batchSize);
            now += TimeUnit.SECONDS.toNanos(29);
            peer.receive(new HeadersMessage(batch));
            assertEquals(Peer.State.Connecting, peer.state);
            assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, peer.timeoutMillis);
            tip = batch[batch.length - 1];
        }
        now += TimeUnit.SECONDS.toNanos(11);
        peer.receive(new HeadersMessage(new MainnetHeadersTest.TestHeader(tip, 1)));
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(target, manager.getVerifiedSyncHeight());
        assertEquals(0, wallet.writes);
    }

    @Test public void shortBatchesRenewTheDeadlineOnlyAfterEnoughNewHeights() throws Exception {
        initDownload(new HeaderWallet(), false);
        Block[] batch = headerBatch(null, HeadersMessage.MAX_HEADERS);
        CheckingPeer peer = new CheckingPeer(wallet.height + batch.length);
        for (int i = 0; i < 9; i++) {
            now += TimeUnit.SECONDS.toNanos(29);
            peer.receive(new HeadersMessage(batch[i]));
        }
        now += TimeUnit.SECONDS.toNanos(29);
        peer.receive(new HeadersMessage(Arrays.copyOfRange(batch, 9, batch.length - 1)));
        assertEquals(10000, peer.timeoutMillis);
        now += TimeUnit.SECONDS.toNanos(9);
        Block tip = batch[batch.length - 1];
        peer.receive(new HeadersMessage(tip));
        assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, peer.timeoutMillis);
        now += TimeUnit.SECONDS.toNanos(29);
        peer.receive(new HeadersMessage(new MainnetHeadersTest.TestHeader(tip, 1)));
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(wallet.height + batch.length, manager.getVerifiedSyncHeight());
    }

    @Test public void fullBatchOverlappingReplayedHeightsCannotRestartTheDeadline() throws Exception {
        initDownload(new HeaderWallet(), false);
        Block[] batch = headerBatch(null, HeadersMessage.MAX_HEADERS);
        CheckingPeer peer = new CheckingPeer(wallet.height + batch.length - 1);
        for (int i = 0; i < 10; i++) {
            now += TimeUnit.SECONDS.toNanos(29);
            peer.receive(new HeadersMessage(batch[i]));
        }
        now += TimeUnit.SECONDS.toNanos(5);
        peer.receive(new HeadersMessage(batch)); // The fallback locator replayed the first ten heights.
        assertEquals(Peer.State.Connecting, peer.state);
        assertEquals(5000, peer.timeoutMillis);
        now += TimeUnit.SECONDS.toNanos(5);
        peer.receive(new HeadersMessage());
        assertEquals(Peer.State.Disconnected, peer.state);
        assertNull(peer.verifiedHeaders());
    }

    @Test public void restartCannotExtendTheWaitForProgress() throws Exception {
        initDownload(new HeaderWallet(), false);
        CheckingPeer peer = new CheckingPeer(wallet.tip.getBlockNo());
        peer.receive(new HeadersMessage(wallet.start));
        now += TimeUnit.SECONDS.toNanos(20);
        peer.receive(new HeadersMessage(wallet.start));
        now += TimeUnit.SECONDS.toNanos(10);
        peer.receive(new HeadersMessage(wallet.first, wallet.tip));
        assertEquals(Peer.State.Disconnected, peer.state);
        assertNull(peer.verifiedHeaders());
    }

    @Test public void partialProgressCannotExtendTheOverallConnectionDeadline() throws Exception {
        checkSlowHandshake(10, Peer.State.Disconnected);
    }

    @Test public void partialProgressBeforeDeadlineRestoresNormalTimeoutAfterHandshake() throws Exception {
        checkSlowHandshake(9, Peer.State.Connected);
    }

    private void checkSlowHandshake(int lastDelaySeconds, Peer.State expected) throws Exception {
        initDownload(new HeaderWallet(), false);
        now = TimeUnit.DAYS.toNanos(2);
        CheckingPeer peer = new CheckingPeer(wallet.height + 10);
        Block next = wallet.start;
        for (int i = 0; i < 10; i++) {
            now += TimeUnit.SECONDS.toNanos(29);
            peer.receive(new HeadersMessage(next));
            assertEquals(Peer.State.Connecting, peer.state);
            assertEquals(i == 9 ? 10000 : BitherjSettings.PROTOCOL_TIMEOUT, peer.timeoutMillis);
            next = new MainnetHeadersTest.TestHeader(next, i);
        }
        now += TimeUnit.SECONDS.toNanos(lastDelaySeconds);
        peer.receive(new HeadersMessage(next));
        assertEquals(expected, peer.state);
        if (expected == Peer.State.Connected) {
            assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, peer.timeoutMillis);
            now += TimeUnit.MINUTES.toNanos(6);
            recheck(peer, false, next);
            assertEquals(Peer.State.Connected, peer.state);
        } else {
            assertNull(peer.verifiedHeaders());
            assertFalse(peer.disconnectedUnderPeerLock);
        }
    }

    private Tx trackStaleTransaction(MainnetHeadersTest.ForkWallet db) {
        Tx tx = new Tx();
        db.stale.setBlockRoot(tx.getTxHash());
        tx.setBlockNo(db.stale.getBlockNo());
        AbstractDb.txProvider = (ITxProvider) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{ITxProvider.class}, (proxy, method, args) -> {
                    int height = (Integer) args[0];
                    if (method.getName().equals("unConfirmTxByBlockNo")) {
                        assertEquals(db.stale.getBlockNo(), height);
                        tx.setBlockNo(Tx.TX_UNCONFIRMED);
                    } else {
                        assertEquals("confirmTx", method.getName());
                        for (Object hash : (List<?>) args[1]) {
                            if (Arrays.equals(tx.getTxHash(), (byte[]) hash)) tx.setBlockNo(height);
                        }
                    }
                    return null;
                });
        return tx;
    }

    @Test public void restoredForkWaitsForFilteredBlocksAndReconfirmsOnlyMatchingTransactions() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        next.setBlockRoot(tx.getTxHash());
        SocketPeer peer = connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        assertSame(db.tip, db.getLastBlock());
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        assertArrayEquals(db.tip.getBlockHash(), ((GetBlocksMessage) peer.reply).getLocator().get(0));
        relayHeaders(peer, db.replacement, next);
        assertSame(db.tip, db.getLastBlock());
        assertFalse(manager.doneSyncFromSPV());

        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlock(peer, db.replacement, true);
        tasks.drain();
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        assertArrayEquals(db.replacement.getBlockHash(), ((GetBlocksMessage) peer.reply).getLocator().get(0));
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertFalse(manager.doneSyncFromSPV());

        finishWithMatchingTx(peer, next, tx);
    }

    private void finishWithMatchingTx(SocketPeer peer, Block next, Tx tx) throws Exception {
        next.setTxHashes(Collections.singletonList(tx.getTxHash()));
        manager.relayedBlocks(peer, Collections.singletonList(next));
        tasks.drain();
        assertSame(next, wallet.getLastBlock());
        assertEquals(wallet.height + 4, tx.getBlockNo());
        assertTrue(manager.doneSyncFromSPV());
        assertFalse(manager.isWaitingForBlocks());
        assertEquals(200, AbstractApp.bitherjSetting.getMainnetResumeRecord().length());
    }

    @Test public void restartAfterGapRepairBeforeRollbackStillReconfirmsTransactions() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        Tx tx = trackStaleTransaction(db);
        MainnetHeaders proof = db.replay();
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        next.setBlockRoot(tx.getTxHash());
        proof.append(next);
        proof.saveReplay(db);
        assertSame(db.stale, db.getLastBlock());

        // The app exited before the queued peerConnected callback could roll back the tip.
        initDownload(db, false);
        assertNull(AbstractApp.bitherjSetting.getMainnetResumeRecord());
        SocketPeer peer = connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        assertSame(db.tip, db.getLastBlock());
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlocks(peer, Collections.singletonList(db.replacement));
        tasks.drain();
        finishWithMatchingTx(peer, next, tx);
    }

    @Test public void restartImmediatelyAfterRollbackUsesTheRecordCommittedBeforeDeletion() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet() {
            @Override public void removeBlock(byte[] hash) {
                assertNotNull("Deleting the stale tip without a durable replay target", app.committedResumeRecord);
                super.removeBlock(hash);
            }
        };
        initDownload(db, false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        next.setBlockRoot(tx.getTxHash());
        connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertSame(db.tip, db.getLastBlock());
        manager.stop();
        tasks.drain();

        // Only the synchronous write survived. No later preference update reached disk.
        AbstractApp.bitherjSetting.setMainnetResumeRecord(app.committedResumeRecord);
        newDownloadManager();
        SocketPeer peer = connectPeer(2, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        assertArrayEquals(db.tip.getBlockHash(), ((GetBlocksMessage) peer.reply).getLocator().get(0));
        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlocks(peer, Collections.singletonList(db.replacement));
        tasks.drain();
        finishWithMatchingTx(peer, next, tx);
    }

    @Test public void failedReplayCommitLeavesTheWalletIntactAndAllowsRetry() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        for (int i = 1; i <= 2; i++) {
            app.failCommit = i == 1;
            app.commitFailure = i == 2 ? new IllegalStateException("Storage unavailable") : null;
            connectPeer(i, db.start, db.first, db.tip, db.replacement, next);
            assertSame(db.stale, db.getLastBlock());
            assertSame(db.stale, BlockChain.getInstance().getLastBlock());
            assertEquals(db.stale.getBlockNo(), tx.getBlockNo());
            assertFalse(manager.isRunning());
            assertFalse(manager.doneSyncFromSPV());
            assertNull(app.committedResumeRecord);
            assertNull(AbstractApp.bitherjSetting.getMainnetResumeRecord());
        }
        app.commitFailure = null;
        SocketPeer peer = connectPeer(3, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(Arrays.asList(false, false, true), restoreResults);
        assertSame(db.tip, db.getLastBlock());
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
    }

    @Test public void backgroundReplayCommitFailureCanRetryOnReconnect() throws Exception {
        app.failCommit = true;
        assertBackgroundReplayRetry();
    }

    @Test public void backgroundReplayCommitExceptionKeepsTheCachedPeer() throws Exception {
        app.commitFailure = new IllegalStateException("Storage unavailable");
        assertBackgroundReplayRetry();
    }

    private void assertBackgroundReplayRetry() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        next.setBlockRoot(tx.getTxHash());
        SocketPeer retry = new SocketPeer(1);
        // Stub the transport but exercise the real disconnect and peer removal callbacks.
        Peer failed = new Peer(retry.getPeerAddress()) {
            @Override public void connect() { state = State.Connecting; }
            @Override public void sendMessage(Message message) {}
            @Override public void close() { connectionClosed(); }
        };
        List<InetAddress> cache = new ArrayList<>(Collections.singletonList(retry.getPeerAddress()));
        IPeerProvider saved = AbstractDb.peerProvider;
        AbstractDb.peerProvider = new AbstractPeerProvider() {
            @Override public void connectSucceed(InetAddress address) {}
            @Override public void removePeer(InetAddress address) { cache.remove(address); }
            @Override public IDb getReadDb() { throw new AssertionError(); }
            @Override public IDb getWriteDb() { throw new AssertionError(); }
        };
        try {
            result = failed;
            manager.start();
            tasks.drain();
            finishHandshake(failed, db.start, db.first, db.tip, db.replacement, next);
            assertEquals(Collections.singletonList(retry.getPeerAddress()), cache);
        } finally {
            AbstractDb.peerProvider = saved;
        }
        assertEquals(Peer.State.Disconnected, failed.state);
        assertTrue(manager.getConnectedPeers().isEmpty());
        assertSame(db.stale, db.getLastBlock());
        assertEquals(db.stale.getBlockNo(), tx.getBlockNo());
        assertTrue(manager.isRunning());
        assertTrue(restoreResults.isEmpty());
        assertNotNull(clock.retry);
        assertEquals(5000, clock.delay);

        app.failCommit = false;
        app.commitFailure = null;
        result = retry;
        now += TimeUnit.MILLISECONDS.toNanos(clock.delay);
        clock.retry.run();
        tasks.drain();
        assertSame(retry, manager.getConnectedPeers().get(0));
        finishHandshake(retry, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(GetBlocksMessage.class, retry.reply.getClass());
        assertSame(db.tip, db.getLastBlock());
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlocks(retry, Collections.singletonList(db.replacement));
        tasks.drain();
        finishWithMatchingTx(retry, next, tx);
    }

    @Test public void completedSpvRollbackDoesNotRequireAReplayCommit() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, true);
        app.failCommit = true;
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        SocketPeer peer = connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        assertSame(db.tip, db.getLastBlock());
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertEquals(200, AbstractApp.bitherjSetting.getMainnetResumeRecord().length());
    }

    @Test public void pendingReplaySurvivesDatabaseProgressBeyondTheSavedRecord() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        next.setBlockRoot(tx.getTxHash());
        SocketPeer first = connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        String record = AbstractApp.bitherjSetting.getMainnetResumeRecord();
        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlocks(first, Collections.singletonList(db.replacement));
        tasks.drain();
        assertSame(db.replacement, db.getLastBlock());
        assertNull(MainnetHeaders.restore(Utils.hexStringToByteArray(record), db));
        manager.stop();
        tasks.drain();

        // SQLite committed the first page before the new preferences reached disk.
        AbstractApp.bitherjSetting.setMainnetResumeRecord(record);
        newDownloadManager();
        SocketPeer peer = connectPeer(2, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        assertArrayEquals(db.replacement.getBlockHash(), ((GetBlocksMessage) peer.reply).getLocator().get(0));
        assertFalse(manager.doneSyncFromSPV());
        finishWithMatchingTx(peer, next, tx);
    }

    @Test public void repairingAnotherGapDoesNotDiscardAPendingReplay() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        next.setBlockRoot(tx.getTxHash());
        connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        manager.stop();
        tasks.drain();
        db.rows.remove(db.height + 1);
        assertNull(MainnetHeaders.restore(Utils.hexStringToByteArray(
                AbstractApp.bitherjSetting.getMainnetResumeRecord()), db));
        newDownloadManager();
        SocketPeer peer = connectPeer(2, db.start, db.first, db.tip, db.replacement, next);
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlocks(peer, Collections.singletonList(db.replacement));
        tasks.drain();
        finishWithMatchingTx(peer, next, tx);
    }

    @Test public void restoredForkSurvivesRestartAndWaitsForANewerPeerWithoutReconfirmingADroppedTx() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        Tx tx = trackStaleTransaction(db);
        Block next = new MainnetHeadersTest.TestHeader(db.replacement, 3);
        connectPeer(1, db.start, db.first, db.tip, db.replacement, next);
        assertSame(db.tip, db.getLastBlock());
        manager.stop();
        tasks.drain();
        newDownloadManager();
        connectPeer(2, db.start, db.first, db.tip);
        assertFalse(manager.doneSyncFromSPV());
        assertEquals(-1, manager.getVerifiedSyncHeight());

        Block newer = new MainnetHeadersTest.TestHeader(next, 4);
        SocketPeer peer = connectPeer(3, db.start, db.first, db.tip, db.replacement, next, newer);
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        peer.reply = null;
        db.replacement.setTxHashes(Collections.<byte[]>emptyList());
        next.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlocks(peer, Arrays.asList(db.replacement, next), true);
        tasks.drain();
        assertEquals(GetBlocksMessage.class, peer.reply.getClass());
        assertFalse(manager.doneSyncFromSPV());
        newer.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlock(peer, newer);
        tasks.drain();
        assertEquals(Tx.TX_UNCONFIRMED, tx.getBlockNo());
        assertTrue(manager.doneSyncFromSPV());
        assertEquals(200, AbstractApp.bitherjSetting.getMainnetResumeRecord().length());
    }

    @Test public void upgradingWithALegacyRecordContinuesHeaderSyncFromTheStoredTip() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        db.rows.tailMap(db.height, false).clear();
        db.rows.put(db.first.getBlockNo(), db.first);
        initDownload(db, false);
        AbstractApp.bitherjSetting.setMainnetResumeRecord(MainnetHeadersTest.LEGACY_RECORD);
        SocketPeer peer = connectPeer(1, db.start, db.first, db.tip);
        assertEquals(GetHeadersMessage.class, peer.reply.getClass());
        assertArrayEquals(db.first.getBlockHash(), ((GetHeadersMessage) peer.reply).getLocator().get(0));
        assertEquals(0, db.writes);
        relayHeaders(peer, db.tip);
        assertSame(db.tip, db.getLastBlock());
        assertTrue(manager.doneSyncFromSPV());
        assertNull(app.committedResumeRecord);
        assertEquals(200, AbstractApp.bitherjSetting.getMainnetResumeRecord().length());
    }

    @Test public void restoredGapWithoutRollbackStillUsesInitialHeaderSync() throws Exception {
        MainnetHeadersTest.ForkWallet db = new MainnetHeadersTest.ForkWallet();
        initDownload(db, false);
        Block next = new MainnetHeadersTest.TestHeader(db.stale, 3);
        SocketPeer peer = connectPeer(1, db.start, db.first, db.tip, db.stale, next);
        assertSame(db.stale, db.getLastBlock());
        assertTrue(peer.reply instanceof GetHeadersMessage);
        assertFalse(manager.doneSyncFromSPV());
        relayHeaders(peer, next);
        assertSame(next, db.getLastBlock());
        assertTrue(manager.doneSyncFromSPV());
    }

    private void relayHeaders(SocketPeer peer, Block... blocks) throws Exception {
        peer.reply = null;
        manager.relayedBlockHeadersForMainChain(peer, Arrays.asList(blocks));
        tasks.drain();
    }

    private long recheck(SocketPeer peer, boolean fromRelay, Block... response) throws Exception {
        return recheck(peer, fromRelay ? new MainnetHeadersTest.TestHeader(wallet.start, 42) : null, response);
    }

    private long recheck(SocketPeer peer, Block relayed, Block... response) throws Exception {
        Field instance = PeerManager.class.getDeclaredField("instance");
        instance.setAccessible(true);
        Object saved = instance.get(null);
        try {
            instance.set(null, manager);
            if (relayed != null) relayHeaders(peer, relayed);
            else peer.requestHeaderCheck();
            assertTrue(peer.reply instanceof GetHeadersMessage);
            assertTrue(peer.checkingHeaders());
            long heightDuringCheck = manager.getVerifiedSyncHeight();
            peer.processMessage(new HeadersMessage(response));
            tasks.drain();
            assertFalse(peer.checkingHeaders());
            return heightDuringCheck;
        } finally {
            instance.set(null, saved);
        }
    }

    private CheckingPeer startHeaderRefresh() throws Exception {
        initDownload(new HeaderWallet(), false);
        CheckingPeer peer = new CheckingPeer(wallet.tip.getBlockNo());
        peer.receive(new HeadersMessage(wallet.start, wallet.first, wallet.tip));
        assertEquals(wallet.tip.getBlockNo(), manager.getVerifiedSyncHeight());
        // A refresh must have its own deadline, independent of the earlier handshake.
        now += TimeUnit.MINUTES.toNanos(6);
        peer.receive(new HeadersMessage(new MainnetHeadersTest.TestHeader(wallet.start, 42)));
        assertTrue(peer.checkingHeaders());
        assertEquals(-1, manager.getVerifiedSyncHeight());
        return peer;
    }

    @Test public void stalledRefreshTimesOutAndHandsOffToVerifiedStandby() throws Exception {
        CheckingPeer peer = startHeaderRefresh();
        SocketPeer standby = connectHeaderPeer(1);
        Block[] batch = headerBatch(null, HeadersMessage.MAX_HEADERS);
        peer.receive(new HeadersMessage(batch));
        int changes = peer.timeoutChanges;
        now += TimeUnit.SECONDS.toNanos(20);
        peer.receive(new HeadersMessage(batch));
        assertEquals(changes, peer.timeoutChanges);
        assertTrue(peer.checkingHeaders());
        now += TimeUnit.SECONDS.toNanos(10);
        peer.receive(new HeadersMessage());
        assertEquals(Peer.State.Disconnected, peer.state);
        assertFalse(peer.disconnectedUnderPeerLock);
        assertEquals(wallet.tip.getBlockNo(), peer.getVersionLastBlockHeight());
        manager.peerDisconnected(peer, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertSame(standby, manager.getDownloadingPeer());
        assertEquals(wallet.tip.getBlockNo(), manager.getVerifiedSyncHeight());
    }

    @Test public void refreshAllowsOnlyOneRestartEvenBeforeTheTimeout() throws Exception {
        CheckingPeer peer = startHeaderRefresh();
        Block[] batch = headerBatch(null, HeadersMessage.MAX_HEADERS);
        peer.receive(new HeadersMessage(batch));
        peer.receive(new HeadersMessage(batch));
        assertEquals(Peer.State.Connected, peer.state);
        peer.receive(new HeadersMessage(batch));
        assertEquals(Peer.State.Disconnected, peer.state);
        assertFalse(peer.disconnectedUnderPeerLock);
        assertEquals(-1, manager.getVerifiedSyncHeight());
    }

    @Test public void refreshCanRetryAnEmptyProbeAndResumeAfterOneReorg() throws Exception {
        CheckingPeer peer = startHeaderRefresh();
        Message request = peer.reply;
        int changes = peer.timeoutChanges;
        peer.receive(new HeadersMessage());
        assertNotSame(request, peer.reply);
        assertEquals(changes, peer.timeoutChanges);
        Block[] batch = headerBatch(null, HeadersMessage.MAX_HEADERS);
        peer.receive(new HeadersMessage(batch));
        batch[batch.length - 1] = new MainnetHeadersTest.TestHeader(batch[batch.length - 2], 42);
        peer.receive(new HeadersMessage(batch));
        peer.receive(new HeadersMessage());
        assertFalse(peer.checkingHeaders());
        assertEquals(batch[batch.length - 1].getBlockNo(), manager.getVerifiedSyncHeight());
        assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, peer.timeoutMillis);
    }

    @Test public void progressingRefreshCanContinueBeyondFiveMinutes() throws Exception {
        CheckingPeer peer = startHeaderRefresh();
        Block tip = null;
        for (int i = 0; i < 11; i++) {
            Block[] batch = headerBatch(tip, HeadersMessage.MAX_HEADERS);
            now += TimeUnit.SECONDS.toNanos(29);
            peer.receive(new HeadersMessage(batch));
            assertEquals(Peer.State.Connected, peer.state);
            assertEquals(-1, manager.getVerifiedSyncHeight());
            tip = batch[batch.length - 1];
        }
        peer.receive(new HeadersMessage());
        assertEquals(tip.getBlockNo(), manager.getVerifiedSyncHeight());
        assertEquals(BitherjSettings.PROTOCOL_TIMEOUT, peer.timeoutMillis);
        assertEquals(0, wallet.writes);
    }

    @Test public void repeatedRelayChecksSwitchToStandbyWithoutExcludingTheAddress() throws Exception {
        SocketPeer active = startHeaderDownload();
        relayHeaders(active, wallet.first, wallet.tip);
        SocketPeer standby = connectHeaderPeer(2);
        standby.pingTime = 50;
        assertEquals(-1, recheck(active, true, wallet.tip));
        assertEquals(Peer.State.Connected, active.state);
        assertEquals(-1, recheck(active, true, wallet.tip));
        assertEquals(Peer.State.Disconnected, active.state);
        assertFalse(active.disconnectedUnderPeerLock);
        manager.peerDisconnected(active, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(wallet.tip.getBlockNo(), manager.getVerifiedSyncHeight());
        assertFalse(manager.isWaitingForBlocks());
        assertEquals(1, acceptedPeers(standby, new SocketPeer(1)).size());

        now += TimeUnit.SECONDS.toNanos(10);
        SocketPeer returning = connectHeaderPeer(1);
        // Even a faster returning peer cannot take over an equally strong, established target.
        returning.pingTime = 1;
        assertEquals(wallet.tip.getBlockNo(), recheck(returning, true, wallet.tip));
        assertEquals(Peer.State.Connected, returning.state);
        assertEquals(wallet.tip.getBlockNo(), recheck(returning, true, wallet.tip));
        assertEquals(Peer.State.Disconnected, returning.state);
        assertEquals(wallet.tip.getBlockNo(), manager.getVerifiedSyncHeight());
    }

    @Test public void normalHeaderProgressAndStrongerProofEachResetRelayChecks() throws Exception {
        initDownload(new HeaderWallet(), false);
        SocketPeer peer = connectPeer(1, wallet.start, wallet.first);
        relayHeaders(peer, wallet.first);
        recheck(peer, true, wallet.first);
        relayHeaders(peer, wallet.tip);
        assertEquals(wallet.tip.getBlockNo(), peer.getVersionLastBlockHeight());
        recheck(peer, true, wallet.tip);
        assertEquals(Peer.State.Connected, peer.state);
        Block next = new MainnetHeadersTest.TestHeader(wallet.tip, 3);
        recheck(peer, true, wallet.tip, next);
        recheck(peer, true, next);
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(next.getBlockNo(), manager.getVerifiedSyncHeight());
    }

    @Test public void walletHeadersBetweenGapsResetRelayChecksWithTheSameProof() throws Exception {
        initDownload(new HeaderWallet(), false);
        Block next = new MainnetHeadersTest.TestHeader(wallet.tip, 3);
        SocketPeer peer = connectPeer(1, wallet.start, wallet.first, wallet.tip, next);
        // Each out-of-order header is missing its parent locally, but both are in the proof.
        assertEquals(-1, recheck(peer, wallet.tip, next));
        relayHeaders(peer, wallet.first);
        assertEquals(wallet.height + 1, manager.getLastBlockHeight());
        assertEquals(-1, recheck(peer, next, next));
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(next.getBlockNo(), manager.getVerifiedSyncHeight());
        relayHeaders(peer, wallet.tip, next);
        assertEquals(next.getBlockNo(), manager.getLastBlockHeight());
        assertFalse(manager.isWaitingForBlocks());
    }

    @Test public void singleFilteredBlockResetsRelayChecksOnlyOnProgress() throws Exception {
        checkFilteredRelayProgress(false);
    }

    @Test public void batchedFilteredBlocksResetRelayChecksOnlyOnProgress() throws Exception {
        stubTxConfirmation();
        checkFilteredRelayProgress(true);
    }

    private void checkFilteredRelayProgress(boolean batch) throws Exception {
        SocketPeer peer = startDownload(true);
        recheck(peer, true, wallet.tip);
        wallet.first.setTxHashes(Collections.<byte[]>emptyList());
        Runnable relay = batch ? () -> manager.relayedBlocks(peer, Collections.singletonList(wallet.first))
                : () -> manager.relayedBlock(peer, wallet.first);
        relay.run();
        tasks.drain();
        assertEquals(wallet.height + 1, manager.getLastBlockHeight());
        recheck(peer, true, wallet.tip);
        assertEquals(Peer.State.Connected, peer.state);
        assertEquals(wallet.tip.getBlockNo(), manager.getVerifiedSyncHeight());
        relay.run(); // Replaying the same block must not reset the count.
        tasks.drain();
        assertEquals(1, wallet.writes);
        recheck(peer, true, wallet.tip);
        assertEquals(Peer.State.Disconnected, peer.state);
    }

    @Test public void progressFromAnotherPeerDoesNotResetRelayChecks() throws Exception {
        SocketPeer active = startDownload(true);
        SocketPeer standby = connectHeaderPeer(2);
        recheck(active, true, wallet.tip);
        wallet.first.setTxHashes(Collections.<byte[]>emptyList());
        manager.relayedBlock(standby, wallet.first);
        tasks.drain();
        assertEquals(wallet.height + 1, manager.getLastBlockHeight());
        assertEquals(Peer.State.Connected, active.state);
        recheck(active, true, wallet.tip);
        assertEquals(Peer.State.Disconnected, active.state);
    }

    @Test public void requestedRefreshDoesNotCountAndNoStandbyKeepsSendingBlocked() throws Exception {
        SocketPeer peer = startHeaderDownload();
        recheck(peer, false, wallet.tip);
        recheck(peer, false, wallet.tip);
        recheck(peer, true, wallet.tip);
        assertEquals(Peer.State.Connected, peer.state);
        recheck(peer, true, wallet.tip);
        assertEquals(Peer.State.Disconnected, peer.state);
        manager.peerDisconnected(peer, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertEquals(-1, manager.getVerifiedSyncHeight());
        assertFalse(manager.isConnected());
    }

    @Test public void equalWorkRetainsTargetButStrongerForkCanTakeOver() throws Exception {
        initDownload(new HeaderWallet(), true);
        SocketPeer active = connectPeer(1, wallet.start, wallet.first);
        active.pingTime = 50;
        SocketPeer standby = connectPeer(2, wallet.start, wallet.first);
        assertSame(active, manager.getDownloadingPeer());
        Block fork = new MainnetHeadersTest.TestHeader(wallet.start, 4);
        Block next = new MainnetHeadersTest.TestHeader(fork, 5);
        recheck(standby, true, wallet.start, fork, next);
        assertSame(standby, manager.getDownloadingPeer());
        assertEquals(next.getBlockNo(), manager.getVerifiedSyncHeight());
    }

    @Test public void standbyWithMeasuredPingWinsOverUnknownPingOnEqualWork() throws Exception {
        SocketPeer active = startHeaderDownload();
        SocketPeer measured = connectHeaderPeer(2);
        measured.pingTime = 50;
        connectHeaderPeer(3);
        active.disconnect();
        manager.peerDisconnected(active, Peer.DisconnectReason.Normal);
        tasks.drain();
        assertSame(measured, manager.getDownloadingPeer());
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

    private void stubTxConfirmation() {
        AbstractDb.txProvider = (ITxProvider) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{ITxProvider.class}, (proxy, method, args) -> {
                    assertEquals("confirmTx", method.getName());
                    return null;
                });
    }

    @Test public void batchedFilteredBlockResetsHeaderTimeoutAndRetry() throws Exception {
        stubTxConfirmation();
        checkFilteredBlockProgress(true);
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

    @Test public void pendingSendAtChainTipDoesNotStartAnotherDownloadOnRestart() throws Exception {
        HeaderWallet db = new HeaderWallet() {
            @Override public List<Block> getBlocksFrom(int h) {
                // Restoring the cached header proof also reads the period's first block.
                return h < height ? Arrays.asList(tip, first, start) : super.getBlocksFrom(h);
            }
        };
        db.last = db.tip;
        initDownload(db, true);
        Tx stripped = payment(HDAccountUtils.getRedeemScript(new byte[33]));
        for (int i = 1; i <= 2; i++) {
            newDownloadManager(Collections.singletonList(stripped));
            SocketPeer peer = connectHeaderPeer(i);
            assertTrue(peer.reply instanceof MemoryPoolMessage);
            assertEquals(0, peer.announcements);
            assertFalse(manager.isWaitingForBlocks());
            assertEquals(0, clock.scheduled);
            assertEquals(0, db.writes);
            manager.stop();
            tasks.drain();
        }
    }

    @Test public void incrementalWatchRequiresALoadedFilterAndAnActiveConnection() throws Exception {
        SocketPeer peer = connect(1);
        manager.setOnlyBroadcasting(false);
        manager.publishTransaction(payment(new byte[]{0x51}));
        tasks.drain();
        assertEquals(1, peer.announcements);
        assertNull(peer.reply);

        BloomFilter loaded = new BloomFilter(100, 0.001, 42);
        peer.sendFilterLoadMessage(loaded);
        manager.setOnlyBroadcasting(true);
        manager.publishTransaction(payment(new byte[]{0x52}));
        tasks.drain();
        assertEquals(2, peer.announcements);
        assertSame(loaded, peer.reply);
        peer.disconnect();
        peer.watchPayment(Sha256Hash.ZERO_HASH);
        assertSame(loaded, peer.reply);
    }

    @Test public void publishDoesNotWaitForAConcurrentFilterRebuild() throws Exception {
        SocketPeer peer = connect(1);
        manager.setOnlyBroadcasting(false);
        peer.sendFilterLoadMessage(new BloomFilter(100, 0.001, 42));
        Tx tx = payment(new byte[]{0x51});
        Field lock = PeerManager.class.getDeclaredField("bloomFilterLock");
        lock.setAccessible(true);
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            synchronized (lock.get(manager)) {
                worker.submit(() -> {
                    manager.publishTransaction(tx);
                    tasks.drain();
                    return null;
                }).get(3, TimeUnit.SECONDS);
            }
            assertEquals(1, peer.announcements);
            assertTrue(peer.reply instanceof FilterAddMessage);
            assertEquals(1, clock.scheduled);
        } finally {
            worker.shutdownNow();
        }
    }

    @Test public void periodicFilterLoadKeepsPaymentsAddedBeforeGetData() throws Exception {
        publishDuringFilterLoad(false);
    }

    @Test public void disconnectDuringFilterLoadDropsQueuedAdditionsAndGetData() throws Exception {
        publishDuringFilterLoad(true);
    }

    private void publishDuringFilterLoad(boolean disconnect) throws Exception {
        useWallet();
        CountDownLatch loading = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        List<Message> messages = Collections.synchronizedList(new ArrayList<Message>());
        SocketPeer peer = new SocketPeer() {
            @Override public void sendMessage(Message message) {
                if (message instanceof BloomFilter && !messages.isEmpty()) {
                    loading.countDown();
                    try {
                        assertTrue(resume.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException e) {
                        throw new AssertionError(e);
                    }
                }
                messages.add(message);
            }
        };
        result = peer;
        manager.start();
        tasks.drain();
        peer.state = Peer.State.Connected;
        peer.sendFilterLoadMessage(manager.bloomFilterForPeer(peer));
        Field count = Peer.class.getDeclaredField("filterBlockCount");
        count.setAccessible(true);
        count.setInt(peer, 100);
        Field instance = PeerManager.class.getDeclaredField("instance");
        instance.setAccessible(true);
        Object saved = instance.get(null);
        ExecutorService network = Executors.newSingleThreadExecutor();
        try {
            instance.set(null, manager);
            Future<?> refresh = network.submit(() -> peer.sendGetDataMessageWithTxHashesAndBlockHashes(
                    null, Collections.singletonList(Sha256Hash.ZERO_HASH)));
            assertTrue(loading.await(5, TimeUnit.SECONDS));
            Tx first = payment(new byte[]{0x51});
            Tx second = payment(new byte[]{0x52});
            useWallet(first, second);
            manager.publishTransaction(first);
            manager.publishTransaction(second);
            tasks.drain();
            if (disconnect) peer.disconnect();
            resume.countDown();
            refresh.get(5, TimeUnit.SECONDS);
            assertEquals(2, peer.announcements);
            if (disconnect) {
                for (Message message : messages) assertTrue(message instanceof BloomFilter);
                return;
            }

            // Apply the messages in wire order. A later filterload replaces all earlier additions.
            BloomFilter remote = null;
            for (Message message : messages) {
                if (message instanceof BloomFilter) {
                    remote = new BloomFilter(message.bitcoinSerialize());
                } else if (message instanceof FilterAddMessage) {
                    remote.insert(Arrays.copyOfRange(message.bitcoinSerialize(), 1, 33));
                } else if (message instanceof GetDataMessage) {
                    assertTrue(remote.contains(first.getTxHash()));
                    assertTrue(remote.contains(second.getTxHash()));
                    return;
                }
            }
            fail("Missing getdata");
        } finally {
            resume.countDown();
            network.shutdownNow();
            instance.set(null, saved);
        }
    }

    @Test public void deletingAPaymentRemovesItsWatchOnReconnect() throws Exception {
        Tx stripped = payment(HDAccountUtils.getRedeemScript(new byte[33]));
        useWallet(stripped);
        manager = newManager(Collections.singletonList(stripped));
        SocketPeer peer = connect(1);
        BloomFilter cached = manager.bloomFilterForPeer(peer);
        assertTrue(cached.contains(stripped.getTxHash()));
        assertSame(cached, manager.bloomFilterForPeer(peer));
        useWallet();
        assertFalse(manager.bloomFilterForPeer(peer).contains(stripped.getTxHash()));
        manager.stop();
        SocketPeer next = connect(2);
        assertFalse(manager.bloomFilterForPeer(next).contains(stripped.getTxHash()));
        assertEquals(0, next.announcements);
    }

    @Test public void rollbackRestoresPaymentWatchWithoutRebroadcastingIt() throws Exception {
        Tx stripped = payment(HDAccountUtils.getRedeemScript(new byte[33]));
        useWallet(stripped);
        manager = newManager(Collections.singletonList(stripped));
        SocketPeer peer = connect(1);
        assertTrue(manager.bloomFilterForPeer(peer).contains(stripped.getTxHash()));
        useWallet();
        manager.removeConfirmedTransactions(Collections.singletonList(stripped.getTxHash()));
        assertFalse(manager.bloomFilterForPeer(peer).contains(stripped.getTxHash()));
        useWallet(stripped);
        assertTrue(manager.bloomFilterForPeer(peer).contains(stripped.getTxHash()));
        assertNull(manager.requestedTransaction(peer, stripped.getTxHash()));
        assertEquals(0, peer.announcements);
    }

    private void useWallet(Tx... pendingSends) {
        Object walletDb = Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{ITxProvider.class, IAddressProvider.class, IHDAccountProvider.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getPendingSendHashes":
                            Set<Sha256Hash> hashes = new HashSet<>();
                            for (Tx tx : pendingSends) hashes.add(new Sha256Hash(tx.getTxHash()));
                            return hashes;
                        case "getOuts": case "getAddresses": case "getHDSeeds": case "getHDAccountSeeds":
                            return Collections.emptyList();
                        case "getAliases": case "getVanitylens": return Collections.emptyMap();
                        default: throw new AssertionError(method);
                    }
                });
        AbstractDb.txProvider = (ITxProvider) walletDb;
        AbstractDb.addressProvider = (IAddressProvider) walletDb;
        AbstractDb.hdAccountProvider = (IHDAccountProvider) walletDb;
    }

    @Test public void filtersWatchStrippedAndNewPaymentsWithoutPublishingStrippedCopies() throws Exception {
        Tx stripped = payment(HDAccountUtils.getRedeemScript(new byte[33]));
        useWallet(stripped);
        manager = newManager(Collections.singletonList(stripped));
        SocketPeer peer = connect(1);
        manager.setOnlyBroadcasting(false);
        BloomFilter original = manager.bloomFilterForPeer(peer);
        assertTrue(original.contains(stripped.getTxHash()));
        assertEquals(0, peer.announcements);
        peer.sendFilterLoadMessage(original);
        Tx fresh = payment(new byte[]{0x51}, HDAccountUtils.getRedeemScript(new byte[33]));
        fresh.setIsSegwitAddress(true);
        fresh.setWitnesses(Arrays.asList(new byte[]{0}, new byte[]{1, 1, 42}));
        fresh.setIsSigned(true);
        Tx blockCopy = new Tx(fresh.bitcoinSerialize());
        assertTrue(blockCopy.isSegwitTx());
        assertFalse(Arrays.equals(stripped.getTxHash(), blockCopy.getTxHash()));
        byte[] before = original.bitcoinSerialize();
        AbstractDb.txProvider = (ITxProvider) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{ITxProvider.class}, (p, m, args) -> { throw new AssertionError(m); });
        manager.publishTransaction(fresh);
        tasks.drain();
        assertArrayEquals(before, original.bitcoinSerialize());
        assertTrue(peer.reply instanceof FilterAddMessage);
        ByteArrayOutputStream packet = new ByteArrayOutputStream();
        new BitcoinSerializer().serialize(peer.reply, packet);
        byte[] bytes = packet.toByteArray();
        assertEquals("filteradd", new String(bytes, 4, 9, "US-ASCII"));
        assertEquals(24 + 1 + 32, bytes.length);
        assertEquals(32, bytes[24]);
        byte[] added = Arrays.copyOfRange(bytes, 25, bytes.length);
        assertArrayEquals(blockCopy.getTxHash(), added);
        BloomFilter wire = new BloomFilter(before);
        wire.insert(added);
        assertTrue(wire.contains(stripped.getTxHash()));
        assertTrue(wire.contains(fresh.getTxHash()));
        assertEquals(1, peer.announcements);

        useWallet(stripped, fresh);
        assertTrue(manager.bloomFilterForPeer(peer).contains(fresh.getTxHash()));
        manager.stop();
        SocketPeer next = connect(2);
        manager.setOnlyBroadcasting(false);
        BloomFilter rebuilt = manager.bloomFilterForPeer(next);
        assertTrue(rebuilt.contains(stripped.getTxHash()));
        assertTrue(rebuilt.contains(fresh.getTxHash()));
        assertEquals(1, next.announcements);
        assertNull(manager.requestedTransaction(next, stripped.getTxHash()));

        manager.removeConfirmedTransactions(Arrays.asList(stripped.getTxHash(), fresh.getTxHash()));
        useWallet();
        manager.requestBloomFilterRecalculate();
        BloomFilter confirmed = manager.bloomFilterForPeer(next);
        assertFalse(confirmed.contains(stripped.getTxHash()));
        assertFalse(confirmed.contains(fresh.getTxHash()));
    }

    @Test public void bloomFilterKeepsDownloadPeerDuringDisconnect() throws Exception {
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
            useWallet();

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
        assertEquals(1, atLimit.failures);
        assertEquals(1, aboveLimit.failures);
        assertEquals(1, normal.failures);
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
