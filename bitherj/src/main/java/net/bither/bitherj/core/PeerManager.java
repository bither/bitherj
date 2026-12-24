/*
* Copyright 2014 http://Bither.net
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*    http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

package net.bither.bitherj.core;

import net.bither.bitherj.AbstractApp;
import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.net.NioClientManager;
import net.bither.bitherj.utils.BlockUtil;
import net.bither.bitherj.utils.DnsDiscovery;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.Utils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.nio.channels.NotYetConnectedException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

public class PeerManager {

    public static final String ConnectedChangeBroadcast = PeerManager.class.getPackage().getName
            () + ".peer_manager_connected_change";
    private static final Logger log = LoggerFactory.getLogger(PeerManager.class);
    private static final int MAX_CONNECT_FAILURE_COUNT = 6;

    private static final int MaxPeerCount = 100;
    private static final int MaxConnectFailure = 20;
    private static final int FIRST_RETRY_SECONDS = 5;
    private static final int MAX_RETRY_SECONDS = 60;

    private static Object newInstanceLock = new Object();

    private static PeerManager instance;

    private final PeerManagerExecutorService executor;
    private final Timer peerTimer;

    private AtomicBoolean running;
    private AtomicBoolean connected;
    // Multiple stop/start pairs can queue before the single executor detaches the old sockets.
    private final AtomicInteger pendingPeerCleanups = new AtomicInteger();

    private long tweak, syncStartHeight, filterUpdateHeight;
    // The network thread records arrivals even while the manager is processing earlier messages.
    private volatile long lastRelayTime;
    // Only wallet progress on the manager executor extends the initial header download.
    private long lastHeaderProgressNanos;
    private boolean retriedHeaderDownload;
//    public long earliestKeyTime;

    private final Object bloomFilterLock = new Object();
    private BloomFilter bloomFilter;
    private Set<Sha256Hash> cachedPendingSendHashes;
    private int bloomFilterElementCount;
    private double filterFpRate;

    private int connectFailure;
    private volatile int nextRetrySeconds = FIRST_RETRY_SECONDS;
    private volatile ReconnectTask pendingReconnect;
    private final Set<Peer> connectedPeers;
    // A cached DNS answer can point straight back at the socket that just closed.
    private final HashMap<InetAddress, Long> retryAfter = new HashMap<InetAddress, Long>();
    // Keep filtering relayed IPs without retaining disconnected peers and their header proofs.
    private final Set<InetAddress> abandonedPeerAddresses = new HashSet<>();
    private final HashMap<Sha256Hash, HashSet<Peer>> txRelays;
    // Send, peer request and confirmation callbacks can run on different threads.
    private final ConcurrentHashMap<Sha256Hash, Tx> publishedTx;

    private volatile boolean synchronizing;
    private volatile Peer downloadingPeer;
    // A caught-up wallet can have a verified sync target without an active download.
    private volatile Peer syncTarget;
    private volatile Peer refreshingStandby;
    private RelaySearch relaySearch;
    private volatile MainnetHeaders cachedHeaders;
    private Callable<Block> recoveryCandidates;
    private boolean retryReplay;
    private int filteredReplayTarget;
    private String savedRecord;
    private int suggestedHeight;
    private InetAddress reportingPeer;
    private long nextHeightCheck;
    private Block checkingSeed;
    private MainnetHeaders initialCheck;

    MainnetHeaders cachedHeaders() {
        return cachedHeaders;
    }

    Callable<Block> newRecoveryCandidates(int height) {
        return BlockUtil.recoveryCandidates(height);
    }

    private void resetPendingRecovery() {
        recoveryCandidates = null;
        retryReplay = false;
        if (cachedHeaders != null && cachedHeaders.needsReplay()) cachedHeaders = null;
    }

    // Called on the manager executor before opening sockets, never on the UI thread.
    private void restoreHeaders(ReconnectTask attempt) throws Exception {
        if (retryReplay) {
            Block next = recoveryCandidates.call();
            if (pendingReconnect != attempt || !isRunning()) throw new CancellationException();
            cachedHeaders = cachedHeaders.retryReplay(next, AbstractDb.blockProvider);
            retryReplay = false;
            return;
        }
        if (cachedHeaders != null || AbstractDb.blockProvider == null) return;
        try {
            String record = AbstractApp.bitherjSetting.getMainnetResumeRecord();
            if (record != null && (record.length() == 200 || record.length() == 208)) {
                byte[] bytes = Utils.hexStringToByteArray(record);
                if (!doneSyncFromSPV()) {
                    filteredReplayTarget = MainnetHeaders.pendingReplayTarget(bytes, AbstractDb.blockProvider);
                }
                cachedHeaders = MainnetHeaders.restore(bytes, AbstractDb.blockProvider);
                if (cachedHeaders != null) savedRecord = record;
            }
        } catch (RuntimeException e) {
            log.warn("Ignoring unusable mainnet resume record", e);
        }
        if (cachedHeaders == null) {
            cachedHeaders = MainnetHeaders.fromWallet(AbstractDb.blockProvider, (height, hash) -> {
                Block recovered;
                if (hash == null) {
                    recoveryCandidates = newRecoveryCandidates(height);
                    recovered = recoveryCandidates.call();
                } else {
                    recovered = BlockUtil.downloadSpvBlockAtHeight(height, hash);
                }
                if (pendingReconnect != attempt || !isRunning()) throw new CancellationException();
                return recovered;
            });
        }
    }

    private boolean canCheckInitialHeight(int height) {
        if (!isRunning() || pendingPeerCleanups.get() != 0 || isConnected() || cachedHeaders == null
                || cachedHeaders.needsReplay() || (doneSyncFromSPV() && height != cachedHeaders.firstHeight))
            return false;
        for (Peer peer : getConnectedPeers()) if (peer.state == Peer.State.Connected) return false;
        Block local = AbstractDb.blockProvider.getLastBlock();
        return local != null && local.getBlockNo() == cachedHeaders.firstHeight
                && Arrays.equals(local.getBlockHash(), cachedHeaders.anchor().getBlockHash())
                && AbstractDb.blockProvider.getBlockCount() == 1;
    }

    // Two distinct peers can trigger a lookup. Neither their heights nor the API alone change the wallet.
    boolean shouldCheckInitialHeight(Peer peer) {
        if (peer.suggestedHeight <= 0 || checkingSeed != null || initialCheck != null
                || !canCheckInitialHeight(peer.suggestedHeight)) return false;
        if (suggestedHeight != peer.suggestedHeight) {
            suggestedHeight = peer.suggestedHeight;
            reportingPeer = peer.getPeerAddress();
            return false;
        }
        long now = nanoTime();
        if (peer.getPeerAddress().equals(reportingPeer) || (nextHeightCheck != 0 && now - nextHeightCheck < 0))
            return false;
        nextHeightCheck = now + TimeUnit.MINUTES.toNanos(1);
        return true;
    }

    private void checkInitialHeight(int height) {
        Block seed = checkingSeed = cachedHeaders.anchor().cloneAsHeader();
        // A slow fallback API must not delay another peer's handshake or a stop request.
        new Thread(() -> {
            Block checked = null;
            try {
                checked = BlockUtil.checkInitialBlock(seed, height);
            } catch (Exception failure) {
                log.warn("Could not recheck the initial SPV block", failure);
            }
            Block result = checked;
            executor.submit(() -> {
                if (checkingSeed != seed) return;
                checkingSeed = null;
                if (result == null || !canCheckInitialHeight(height)) return;
                initialCheck = new MainnetHeaders(result);
                requestReconnectNow();
            });
        }, "SPV height check").start();
    }

    void verifyRestoredHeaders(Peer peer, MainnetHeaders proof) {
        executor.submit(() -> {
            if (!isCurrentPeer(peer) || peer.state != Peer.State.Connecting) return;
            try {
                if (peer.initialCheck != null) {
                    synchronized (PeerManager.this) {
                        if (proof.tip() != null && proof.firstHeight == peer.initialCheck.firstHeight
                                && proof.matches(peer.initialCheck.anchor().getBlockHash(), proof.firstHeight)
                                && canCheckInitialHeight(proof.firstHeight)
                                && BlockChain.getInstance().correctInitialBlock(cachedHeaders.anchor(),
                                        proof.anchor(), doneSyncFromSPV())) {
                            cachedHeaders = proof;
                            savedRecord = null;
                            // Discard all outstanding handshakes against the old initial block.
                            stop();
                            start();
                            return;
                        }
                    }
                } else if (cachedHeaders != null && cachedHeaders.needsReplay()) {
                    proof.saveReplay(AbstractDb.blockProvider);
                    if (!doneSyncFromSPV()) {
                        filteredReplayTarget = Math.max(filteredReplayTarget, proof.filteredReplayTarget());
                    }
                    cachedHeaders = proof;
                    recoveryCandidates = null;
                    retryReplay = false;
                    peer.finishInitialHeaders(proof);
                    return;
                }
            } catch (RuntimeException failure) {
                log.warn("Could not verify restored wallet headers", failure);
            }
            peer.disconnect();
        });
    }

    // Once rollback removes the stale tip, a restart can no longer infer that transactions
    // need to be scanned. Commit the common ancestor and target on the manager executor first.
    private boolean commitReplayBeforeRollback(MainnetHeaders proof, int start) {
        try {
            Block parent = AbstractDb.blockProvider.getMainChainBlockByHeight(start);
            if (parent == null || parent.getBlockNo() != start
                    || !Arrays.equals(parent.calculateHash(), parent.getBlockHash())) return false;
            byte[] bytes = proof.resumeRecord(parent, proof.tip().getBlockNo());
            if (bytes == null) return false;
            String record = Utils.bytesToHexString(bytes);
            if (!AbstractApp.bitherjSetting.commitMainnetResumeRecord(record)) return false;
            savedRecord = record;
            return true;
        } catch (RuntimeException failure) {
            log.warn("Could not persist the pending block scan", failure);
            return false;
        }
    }

    private void rememberHeaders(Peer peer) {
        MainnetHeaders proof = peer.verifiedHeaders();
        if (cachedHeaders == null || proof.compareWork(cachedHeaders) > 0) cachedHeaders = proof;
        try {
            Block local = BlockChain.getInstance().getLastBlock();
            byte[] bytes = proof.resumeRecord(local, filteredReplayTarget);
            if (bytes == null) return;
            if (local.getBlockNo() >= filteredReplayTarget) filteredReplayTarget = 0;
            if (!AbstractApp.bitherjSetting.getDownloadSpvFinish()) {
                AbstractApp.bitherjSetting.setDownloadSpvFinish(true);
                AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(true);
            }
            String record = Utils.bytesToHexString(bytes);
            if (!record.equals(savedRecord)) {
                AbstractApp.bitherjSetting.setMainnetResumeRecord(record);
                savedRecord = record;
            }
        } catch (RuntimeException e) {
            log.warn("Could not save mainnet resume record", e);
        }
    }

    private Timer syncTimeOutTimer;
    private final HashMap<Sha256Hash, PublishAttempt> publishTimeouts = new HashMap<>();

    private static final class PublishAttempt {
        final TimerTask timeout;
        // Peer.equals compares IPs. A replacement socket did not participate in this attempt.
        final Set<Peer> participants = Collections.newSetFromMap(new IdentityHashMap<Peer, Boolean>());

        PublishAttempt(TimerTask timeout, List<Peer> peers) {
            this.timeout = timeout;
            participants.addAll(peers);
        }
    }

    private boolean onlyBroadcasting = false;
    private volatile String customPeerDnsOrIp;
    private int customPeerPort = BitherjSettings.port;

    public static final PeerManager instance() {
        if (instance == null) {
            synchronized (newInstanceLock) {
                if (instance == null) {
                    instance = new PeerManager();
                }
            }
        }
        return instance;
    }

    public void setCustomPeer(String dnsOrIp, int port) {
        customPeerDnsOrIp = dnsOrIp;
        customPeerPort = port;
    }

    private PeerManager() {
        this(new PeerManagerExecutorService(), new Timer("Peer timers", true), AbstractDb.txProvider.getPublishedTxs());
    }

    PeerManager(PeerManagerExecutorService executor, Timer peerTimer, List<Tx> published) {
        this.executor = executor;
        this.peerTimer = peerTimer;
        running = new AtomicBoolean(false);
        connected = new AtomicBoolean(false);
        connectedPeers = Collections.synchronizedSet(new HashSet<Peer>());
        txRelays = new HashMap<Sha256Hash, HashSet<Peer>>();
        publishedTx = new ConcurrentHashMap<>();
        tweak = new Random().nextLong();
        for (Tx tx : published) {
            if (tx.getBlockNo() != Tx.TX_UNCONFIRMED || !tx.hasRequiredWitnesses()) continue;
            byte[] id = tx.getTxHash();
            if (id != null && id.length == 32) publishedTx.put(new Sha256Hash(id), tx);
        }

    }

    public boolean isConnected() {
        return connected.get() && pendingPeerCleanups.get() == 0;
    }

    public boolean isRunning() {
        return running.get();
    }

    public synchronized void start() {
        if (running.getAndSet(true)) {
            if (!isConnected()) requestReconnectNow();
            return;
        }
        log.info("peer manager start");
        connectFailure = 0;
        nextRetrySeconds = FIRST_RETRY_SECONDS;
        reconnect();
    }

    public synchronized void stop() {
        if (!running.getAndSet(false)) return;
        pendingPeerCleanups.incrementAndGet();
        log.info("peer manager stop");
        cancelReconnect();
        if (connected.getAndSet(false)) sendConnectedChangeBroadcast();
        // A manager with only pending handshakes is also running. Detach those peers
        // before a subsequent start, so a late close cannot remove their replacements.
        executor.submit(new Runnable() {
            @Override
            public void run() {
                connected.set(false);
                checkingSeed = null;
                initialCheck = null;
                suggestedHeight = 0;
                reportingPeer = null;
                resetPendingRecovery();
                syncTarget = refreshingStandby = downloadingPeer = null;
                synchronizing = false;
                retriedHeaderDownload = false;
                syncStartHeight = 0;
                List<Peer> previous = getConnectedPeers();
                connectedPeers.clear();
                for (PublishAttempt attempt : publishTimeouts.values()) attempt.timeout.cancel();
                publishTimeouts.clear();
                // Clear before the next queued connect, without making the caller wait on the DB.
                requestBloomFilterRecalculate();
                pendingPeerCleanups.decrementAndGet();
                resetRelaySearch();
                cancelTimeoutTimer();
                retryAfter.clear();
                for (Peer peer : previous) {
                    peer.disconnect();
                    for (Set<Peer> relays : txRelays.values()) relays.remove(peer);
                }
                if (!previous.isEmpty()) sendPeerCountChangeNotification();
            }
        });
    }

    public void notifyMaxConnectedPeerCountChange() {
        if (running.get()) {
            requestReconnectNow();
            checkMempoolPeers();
        }
    }

    public void clearPeerAndRestart() {
        this.stop();
        AbstractDb.peerProvider.recreate();
        this.start();
    }

    public long getLastBlockHeight() {
        Block lastBlock = BlockChain.getInstance().lastBlock;
        return lastBlock == null ? 0 : lastBlock.getBlockNo();
    }

    // One outstanding attempt covers a burst of socket failures. A foreground or
    // network event may expedite a delayed attempt, but must not duplicate a DNS lookup.
    private final class ReconnectTask extends TimerTask {
        volatile boolean delayed;

        ReconnectTask(boolean delayed) {
            this.delayed = delayed;
        }

        @Override
        public void run() {
            delayed = false;
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    connectPeers(ReconnectTask.this);
                }
            });
        }
    }

    private synchronized void cancelReconnect() {
        if (pendingReconnect != null) {
            pendingReconnect.cancel();
            pendingReconnect = null;
        }
    }

    public synchronized void requestReconnectNow() {
        if (pendingReconnect != null && pendingReconnect.delayed) cancelReconnect();
        reconnect();
    }

    private synchronized void reconnect() {
        if (!isRunning() || pendingReconnect != null) return;
        pendingReconnect = new ReconnectTask(false);
        pendingReconnect.run();
    }

    private synchronized void retryConnection() {
        if (!isRunning() || pendingReconnect != null) return;
        if (connectedPeers.isEmpty() && checkingSeed == null && !AbstractApp.bitherjSetting.getDownloadSpvFinish()) {
            // The initial restore screen has its own failure notification and retry action.
            AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
            stop();
            return;
        }
        connectFailure = 0;
        log.info("Retrying peer discovery in {} seconds", nextRetrySeconds);
        pendingReconnect = new ReconnectTask(true);
        peerTimer.schedule(pendingReconnect, nextRetrySeconds * 1000L);
        nextRetrySeconds = Math.min(nextRetrySeconds * 2, MAX_RETRY_SECONDS);
    }

    long nanoTime() {
        return System.nanoTime();
    }

    private void connectPeers(ReconnectTask attempt) {
        if (pendingReconnect != attempt || !isRunning()) return;
        int before = connectedPeers.size();
        try {
            if (retryReplay && before != 0) return;
            try {
                restoreHeaders(attempt);
            } catch (Exception failure) {
                synchronized (this) {
                    if (pendingReconnect != attempt || !isRunning()) return;
                    log.warn("Could not restore wallet headers", failure);
                    if (BlockUtil.isTemporaryRecoveryFailure(failure) && AbstractApp.bitherjSetting.getDownloadSpvFinish()) {
                        // Restart with fresh sources on the normal reconnect backoff in finally.
                        resetPendingRecovery();
                        return;
                    }
                    stop();
                    AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
                }
                return;
            }
            if (pendingReconnect != attempt || !isRunning()) return;
            log.info("reconnect {},{}", connectedPeers.size(), getMaxPeerConnect());
            if (connectedPeers.size() >= getMaxPeerConnect()) return;
            long now = nanoTime();
            Iterator<Long> deadlines = retryAfter.values().iterator();
            while (deadlines.hasNext()) {
                if (now - deadlines.next() >= 0) deadlines.remove();
            }
            for (Peer peer : bestPeers()) {
                // DNS can finish after a manual stop or a network policy change.
                if (pendingReconnect != attempt || !isRunning() || connectedPeers.size() >= getMaxPeerConnect()) break;
                if (retryAfter.containsKey(peer.getPeerAddress())) continue;
                if (connectedPeers.add(peer)) {
                    peer.initialCheck = initialCheck;
                    initialCheck = null;
                    peer.connect();
                }
            }
            sendPeerCountChangeNotification();
        } finally {
            synchronized (this) {
                if (pendingReconnect == attempt) {
                    pendingReconnect = null;
                    if (!retryReplay && connectedPeers.size() == before && before < getMaxPeerConnect()) retryConnection();
                }
            }
        }
    }

    public List<Peer> getConnectedPeers() {
        // Iterate a snapshot so peer callbacks never run under the set lock.
        return new CopyOnWriteArrayList<Peer>(connectedPeers);
    }

    Set<Peer> bestPeers() {
        int limit = getMaxPeerConnect();
        Set<Peer> peers = new LinkedHashSet<Peer>(getPeersFromCustomPeer());
        if (peers.size() < limit) {
            addAvailable(peers, AbstractDb.peerProvider.getPeersWithLimit(limit + retryAfter.size()));
        }
        log.info("{} dbpeers", peers.size());
        if (peers.size() < limit) {
            // A temporarily unreachable seed must not invalidate cached addresses.
            DnsDiscovery dns = DnsDiscovery.instance();
            addSeedPeers(peers, dns.getBloomPeers(5, TimeUnit.SECONDS));
            if (peers.size() < limit) addSeedPeers(peers, dns.getPeers(5, TimeUnit.SECONDS));
        }
        log.info("{} totalpeers", peers.size());
        return peers;
    }

    private void addAvailable(Set<Peer> peers, List<Peer> candidates) {
        for (Peer peer : candidates) {
            if (!retryAfter.containsKey(peer.getPeerAddress())) peers.add(peer);
        }
    }

    private void addSeedPeers(Set<Peer> peers, Peer[] seeds) {
        Set<Peer> available = new LinkedHashSet<Peer>();
        addAvailable(available, Arrays.asList(seeds));
        if (available.isEmpty()) return;
        AbstractDb.peerProvider.addPeers(new ArrayList<Peer>(available));
        peers.addAll(available);
    }

    private HashSet<Peer> getPeersFromCustomPeer() {
        HashSet<Peer> peers = new HashSet<Peer>();
        if (Utils.isEmpty(customPeerDnsOrIp)) {
            return peers;
        }
        Peer[] ps = DnsDiscovery.instance().getPeers(customPeerDnsOrIp, customPeerPort, 5, TimeUnit.SECONDS);
        for (Peer peer : ps) peer.setCustomPeer();
        Collections.addAll(peers, ps);
        AbstractDb.peerProvider.addPeers(new ArrayList<Peer>(peers));
        return peers;
    }

    @Override
    protected void finalize() throws Throwable {
        executor.shutdownNow();
        super.finalize();
    }

    private void abandonPeer(final Peer peer) {
        if (!isCurrentPeer(peer)) return;
        abandonedPeerAddresses.add(peer.getPeerAddress());
        peer.disconnect();
    }

    private boolean isCurrentPeer(Peer peer) {
        if (!isRunning() || pendingPeerCleanups.get() != 0) return false;
        // Peer.equals compares IP addresses. A previous socket to the same IP can
        // close well after its timeout and after a replacement has connected.
        synchronized (connectedPeers) {
            for (Peer active : connectedPeers) {
                if (active == peer) return true;
            }
        }
        return false;
    }

    private void addRelayedPeers(final Peer fromPeer, final List<Peer> peers) {
        executor.submitRelay(new Runnable() {
            @Override
            public void run() {
                if (!isCurrentPeer(fromPeer)) return;
                ArrayList<Peer> result = new ArrayList<Peer>();
                for (Peer peer : peers) {
                    if (!abandonedPeerAddresses.contains(peer.getPeerAddress())) {
                        result.add(peer);
                    }
                }
                AbstractDb.peerProvider.addPeers(result);
                AbstractDb.peerProvider.cleanPeers();
            }
        });
    }

    private void setBlockHeightForTxs(final int height, final List<byte[]> txHashes) {
        if (txHashes == null || txHashes.size() == 0) {
            return;
        }
        if (height != BitherjSettings.TX_UNCONFIRMED) {
            // update all tx in db
            log.info("update {} txs confirmation", txHashes.size());
            AbstractDb.txProvider.confirmTx(height, txHashes);
            // update all address 's tx and balance
            for (Address address : AddressManager.getInstance().getAllAddresses()) {
                address.setBlockHeight(txHashes, height);
            }

            removeConfirmedTransactions(txHashes);
        }
    }

    // Both single and batched blocks are accepted on the manager executor.
    void removeConfirmedTransactions(List<byte[]> txHashes) {
        if (txHashes == null) return;
        for (byte[] txHash : txHashes) {
            Sha256Hash hash = new Sha256Hash(txHash);
            publishedTx.remove(hash);
            txRelays.remove(hash);
            cancelPublishTimeout(hash);
        }
    }

    public void peerConnected(final Peer peer) {
        if (peer.isRelayProbe()) {
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    acceptRelayProbe(peer);
                }
            });
            return;
        }
        peerHeadersVerified(peer, null);
    }

    // Accessed only on the manager executor. At most one extra handshake at a time, with
    // a bounded candidate list per start. A failed search leaves the wallet peers intact.
    private final class RelaySearch implements Runnable {
        final ArrayDeque<Peer> candidates = new ArrayDeque<Peer>();
        Peer probe;

        // Only resolve seed names off the manager executor. All peer state stays on it.
        @Override
        public void run() {
            final Peer[] seeds = DnsDiscovery.instance().getBloomPeers(5, TimeUnit.SECONDS);
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    if (RelaySearch.this != relaySearch || !isRunning()) return;
                    addCandidates(Arrays.asList(seeds));
                    if (candidates.size() < BitherjSettings.MaxPeerConnections) {
                        addCandidates(AbstractDb.peerProvider.getPeersWithLimit(MaxPeerCount));
                    }
                    tryNextRelay();
                }
            });
        }

        private void addCandidates(List<Peer> choices) {
            for (Peer peer : choices) {
                if (candidates.size() == BitherjSettings.MaxPeerConnections) break;
                if (!connectedPeers.contains(peer) && !candidates.contains(peer)) candidates.add(peer);
            }
        }
    }

    private void resetRelaySearch() {
        if (relaySearch != null && relaySearch.probe != null) relaySearch.probe.disconnect();
        relaySearch = null;
    }

    static Peer relayStandby(List<Peer> peers, Peer target, Peer downloading) {
        Peer standby = null;
        for (Peer peer : peers) {
            if (peer.state != Peer.State.Connected || !peer.highFeeFilter()) return null;
            if (peer != target && peer != downloading && peer.idleForReplacement()) standby = peer;
        }
        return standby;
    }

    private Peer relayStandby() {
        if (!isRunning() || synchronizing || syncTarget == null || refreshingStandby != null
                || isOnlyBroadcasting() || !Utils.isEmpty(customPeerDnsOrIp)
                || !AbstractApp.bitherjSetting.isApplicationRunInForeground() || !doneSyncFromSPV()
                || connectedPeers.size() != BitherjSettings.MaxPeerConnections) return null;
        return relayStandby(getConnectedPeers(), syncTarget, downloadingPeer);
    }

    void checkMempoolPeers() {
        if (!isRunning()) return;
        executor.submit(new Runnable() {
            @Override
            public void run() {
                if (relaySearch != null) {
                    tryNextRelay();
                } else if (relayStandby() != null) {
                    relaySearch = new RelaySearch();
                    new Thread(relaySearch, "Mempool peer discovery").start();
                }
            }
        });
    }

    private void tryNextRelay() {
        if (relaySearch.probe != null) return;
        while (!relaySearch.candidates.isEmpty() && relayStandby() != null) {
            Peer candidate = relaySearch.candidates.remove();
            if (connectedPeers.contains(candidate)) continue;
            relaySearch.probe = candidate;
            candidate.initialCheck = null;
            candidate.setRelayProbe(true);
            candidate.connect();
            return;
        }
    }

    private void acceptRelayProbe(Peer candidate) {
        Peer standby = relayStandby();
        Block tip = BlockChain.getInstance().getLastBlock();
        if (relaySearch == null || relaySearch.probe != candidate || standby == null
                || candidate.state != Peer.State.Connected || !candidate.lowFeeFilter()
                || tip == null || !Arrays.equals(candidate.verifiedHeaders().tip().getBlockHash(), tip.getBlockHash())
                || !connectedPeers.add(candidate)) {
            candidate.disconnect();
            return;
        }
        relaySearch.probe = null;
        candidate.setRelayProbe(false);
        AbstractDb.peerProvider.addPeers(Collections.singletonList(candidate));
        peerHeadersVerified(candidate, null);
        standby.disconnect();
        log.info("Selected a verified peer with a lower fee filter for mempool sync");
    }

    void peerHeadersVerified(final Peer peer, final MainnetHeaders refreshed) {
        if (running.get()) {
            if (refreshed == null && peer.getVersionLastBlockHeight() + 10 < getLastBlockHeight()
                    && AbstractApp.bitherjSetting.getDownloadSpvFinish()
                    && AbstractDb.blockProvider.getMainChainBlock(peer.verifiedHeaders().tip().getBlockHash()) != null) {
                log.warn("Peer height low abandon : " + peer.getPeerAddress().getHostAddress());
                executor.submit(new Runnable() {
                    @Override
                    public void run() {
                        abandonPeer(peer);
                    }
                });
                return;
            }
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    if (!isCurrentPeer(peer) || peer.state != Peer.State.Connected) return;
                    if (!connected.getAndSet(true)) sendConnectedChangeBroadcast();
                    if (refreshed == null) {
                        checkingSeed = null;
                        initialCheck = null;
                        suggestedHeight = 0;
                        log.info("Peer {} connected", peer.getPeerAddress().getHostAddress());
                        connectFailure = 0;
                        nextRetrySeconds = FIRST_RETRY_SECONDS;
                        requestBloomFilterRecalculate();
                        peer.connectSucceed();
                    } else if (!peer.finishHeaderCheck(refreshed)) {
                        return;
                    } else if (peer.repeatedRelayChecksWithoutProgress()) {
                        // Let the usual disconnect handler select a standby without excluding this address.
                        peer.disconnect();
                        return;
                    }
                    if (peer == refreshingStandby && peer.needsHeaderRefresh) {
                        refreshStandby(bestVerifiedPeer());
                        checkPendingRestore();
                        return;
                    }
                    syncWithVerifiedPeer(peer, refreshed != null);
                    if (refreshed == null) checkMempoolPeers();
                    if (peer == refreshingStandby || downloadingPeer != null) refreshingStandby = null;
                    if (refreshed != null) {
                        for (Sha256Hash hash : peer.deferredBlockHashes()) {
                            if (AbstractDb.blockProvider.getMainChainBlock(hash.getBytes()) != null) {
                                peer.resolveDeferredBlock(hash);
                            }
                        }
                    }
                }
            });
        } else {
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    peer.disconnect();
                }
            });
        }
    }

    // A restored wallet must verify its own tip before reporting SPV completion.
    // Let other handshakes finish first, then release the initialization screen for retry.
    private void checkPendingRestore() {
        if (!isRunning() || syncTarget != null || connectedPeers.isEmpty()
                || AbstractApp.bitherjSetting.getDownloadSpvFinish()) return;
        for (Peer candidate : getConnectedPeers()) {
            if (candidate.state == Peer.State.Connecting || (candidate.state == Peer.State.Connected
                    && (candidate.checkingHeaders() || !candidate.needsHeaderRefresh))) return;
        }
        stop();
        AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
    }

    // Runs on the manager executor after a proof changes or a download peer disconnects.
    private void syncWithVerifiedPeer(Peer peer, boolean refreshed) {
        if (isOnlyBroadcasting()) {
            syncTarget = bestVerifiedPeer();
            for (Tx tx : publishedTx.values()) {
                if (tx.getSource() > 0 && tx.getSource() <= MaxPeerCount) {
                    peer.sendInvMessageWithTxHash(new Sha256Hash(tx.getTxHash()));
                }
            }
            return;
        }
        Peer dp = bestVerifiedPeer();
        BlockChain chain = BlockChain.getInstance();
        Block localTip = chain.getLastBlock();
        boolean rolledBack = false;
        while (dp != null && localTip != null) {
            int start = dp.verifiedHeaders().syncStartHeight(localTip, AbstractDb.blockProvider);
            if (start < 0 || dp.getVersionLastBlockHeight() < filteredReplayTarget
                    || (start > dp.getVersionLastBlockHeight()
                    && !AbstractApp.bitherjSetting.getDownloadSpvFinish())) {
                dp.needsHeaderRefresh = true;
                dp = bestVerifiedPeer();
                continue;
            }
            if (start < localTip.getBlockNo()) {
                syncTarget = null;
                if (!doneSyncFromSPV()) {
                    boolean committed = commitReplayBeforeRollback(dp.verifiedHeaders(), start);
                    if (!isCurrentPeer(dp) || chain.getLastBlock() != localTip) return;
                    if (!committed) {
                        if (AbstractApp.bitherjSetting.getDownloadSpvFinish()) {
                            dp.disconnectForStorageFailure();
                        } else {
                            stop();
                            AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
                        }
                        return;
                    }
                }
                if (!chain.rollbackBlock(start)) return;
                rolledBack = true;
            }
            // A restart after repairing the gap can leave only the rollback to do.
            if (filteredReplayTarget > 0 || (rolledBack && !doneSyncFromSPV())) {
                filteredReplayTarget = dp.verifiedHeaders().tip().getBlockNo();
            }
            break;
        }
        if (dp != null) rememberHeaders(dp);
        syncTarget = dp;
        if (downloadingPeer != null && (downloadingPeer.needsHeaderRefresh
                || (dp != null && dp != downloadingPeer && getLastBlockHeight() >= dp.getVersionLastBlockHeight()))) {
            downloadingPeer.setSynchronising(false);
            downloadingPeer = null;
            if (dp == null || getLastBlockHeight() >= dp.getVersionLastBlockHeight()) {
                syncStopped();
            }
        }
        if (dp == null) {
            checkPendingRestore();
            return;
        }
        // Another peer may have filled the gap while the download peer rechecked its headers.
        if (refreshed && peer == dp && downloadingPeer == dp && dp.getSynchronising()
                && getLastBlockHeight() >= dp.getVersionLastBlockHeight()) {
            finishDownloadIfCaughtUp();
            return;
        }
        if (!doneSyncFromSPV() && getLastBlockHeight() >= dp.getVersionLastBlockHeight()) {
            AbstractApp.notificationService.sendBroadcastSyncSPVFinished(true);
        }
        if ((!rolledBack && downloadingPeer == dp && dp.getSynchronising() && (!refreshed || peer != dp))
                || getLastBlockHeight() >= dp.getVersionLastBlockHeight()) {
            if (downloadingPeer != null && getLastBlockHeight() < downloadingPeer
                    .getVersionLastBlockHeight()) {
                return; // don't load bloom filter yet if we're syncing
            }
            peer.sendFilterLoadMessage(bloomFilterForPeer(peer));
            for (Tx tx : publishedTx.values()) {
                if (tx.getSource() > 0 && tx.getSource() <= MaxPeerCount) {
                    peer.sendInvMessageWithTxHash(new Sha256Hash(tx.getTxHash()));
                }
            }
            peer.sendMemPoolMessage();
            return; // we're already connected to a download peer
        }
        if (downloadingPeer != null && downloadingPeer != dp) {
            downloadingPeer.disconnect();
        }
        boolean newDownload = downloadingPeer != dp || rolledBack || !synchronizing;
        downloadingPeer = dp;
        connected.set(true);

        // every time a new wallet address is added, the bloom filter has to be
        // rebuilt, and each address is only used for
        // one transaction, so here we generate some spare addresses to avoid
        // rebuilding the filter each time a wallet
        // transaction is encountered during the blockchain download (generates twice
        // the external gap limit for both
        // address chains)

        requestBloomFilterRecalculate();
        dp.sendFilterLoadMessage(bloomFilterForPeer(dp));

        if (getLastBlockHeight() < dp.getVersionLastBlockHeight()) {

            lastRelayTime = System.currentTimeMillis();
            if (newDownload) resetHeaderRetry();
            synchronizing = true;

            scheduleTimeoutTimer(BitherjSettings.PROTOCOL_TIMEOUT);
            dp.setSynchronising(true);
            requestChainFrom(dp);
            syncStartHeight = getLastBlockHeight();
            sendSyncProgress();
        } else { // we're already synced
            downloadingPeer.setSynchronising(false);
            syncStopped();
            dp.sendGetAddrMessage();
            AbstractApp.notificationService.sendBroadcastSyncSPVFinished(true);
        }
    }

    private void resetHeaderRetry() {
        retriedHeaderDownload = false;
        lastHeaderProgressNanos = nanoTime();
    }

    private void syncStopped() {
        synchronizing = false;
        retriedHeaderDownload = false;
        syncStartHeight = 0;

        for (Peer p : getConnectedPeers()) { // after syncing, load filters and get mempools from the
            // other peers
            if (p != downloadingPeer) {
                p.sendFilterLoadMessage(bloomFilterForPeer(p));
            }
            for (Tx tx : publishedTx.values()) {
                if (tx.getSource() > 0 && tx.getSource() <= MaxPeerCount) {
                    p.sendInvMessageWithTxHash(new Sha256Hash(tx.getTxHash()));
                }
            }
            p.sendMemPoolMessage();
        }
        cancelTimeoutTimer();
        sendSyncProgress();
        checkMempoolPeers();
    }

    // Keep sending blocked across failed handoffs until a standby returns a fresh proof.
    private void refreshStandby(Peer alternate) {
        refreshingStandby = alternate;
        if (alternate != null) alternate.requestHeaderCheck();
        syncTarget = alternate;
    }

    public void peerDisconnected(final Peer peer, final Peer.DisconnectReason reason) {
        executor.submit(new Runnable() {
            @Override
            public void run() {
                if (peer.isRelayProbe()) {
                    if (relaySearch != null && relaySearch.probe == peer) {
                        relaySearch.probe = null;
                        tryNextRelay();
                    }
                    return;
                }
                if (!isCurrentPeer(peer)) return;
                retryAfter.put(peer.getPeerAddress(), nanoTime() + TimeUnit.SECONDS.toNanos(FIRST_RETRY_SECONDS));
                if (reason == Peer.DisconnectReason.Timeout && peer.getPeerConnectedCnt() > MAX_CONNECT_FAILURE_COUNT) {
                    abandonedPeerAddresses.add(peer.getPeerAddress());
                }
                if (reason == Peer.DisconnectReason.NoneProtocol) {
                    peer.connectError();
                } else if (reason != Peer.DisconnectReason.LocalStorage) {
                    peer.connectFail();
                }
                if (peer.verifiedHeaders() == null || reason == Peer.DisconnectReason.NoneProtocol) connectFailure++;
                connectedPeers.remove(peer);
                boolean wasDownloading = downloadingPeer == peer;
                boolean retryRefresh = refreshingStandby == peer;
                boolean reselect = syncTarget == peer || wasDownloading || retryRefresh;
                if (reselect) syncTarget = null;
                log.info("Peer disconnected {} , remaining {} peers , reason: " + reason, peer
                        .getPeerAddress().getHostAddress(), connectedPeers.size());
                // The set also contains sockets that are still handshaking.
                Peer alternate = bestVerifiedPeer();
                if (alternate == null && connected.getAndSet(false)) {
                    sendConnectedChangeBroadcast();
                }
                if (peer.suggestedHeight > 0) {
                    try {
                        if (shouldCheckInitialHeight(peer)) checkInitialHeight(suggestedHeight);
                    } catch (RuntimeException failure) {
                        log.warn("Could not recheck the initial SPV block", failure);
                    }
                }

                sendPeerCountChangeNotification();

                for (Sha256Hash txHash : txRelays.keySet()) {
                    txRelays.get(txHash).remove(peer);
                }

                if (wasDownloading) {
                    downloadingPeer.setSynchronising(false);
                    downloadingPeer = null;
                    syncStopped();
                }

                if (reselect && isRunning()) {
                    if (retryRefresh || (wasDownloading && alternate != null
                            && peer.getVersionLastBlockHeight() > getLastBlockHeight()
                            && alternate.getVersionLastBlockHeight() < peer.getVersionLastBlockHeight())) {
                        refreshStandby(alternate);
                    } else if (alternate != null) {
                        syncWithVerifiedPeer(alternate, false);
                    }
                }
                // Let other handshakes prove the candidate before advancing to the next API.
                if (recoveryCandidates != null && peer.rejectedReplay) {
                    retryReplay = true;
                    retryAfter.remove(peer.getPeerAddress());
                }
                if (retryReplay) {
                    if (connectedPeers.isEmpty()) requestReconnectNow();
                    return;
                }
                checkPendingRestore();
                if (connectFailure >= MaxConnectFailure) {
                    retryConnection();
                } else {
                    reconnect();
                }
            }
        });
    }


    public void relayedPeers(Peer fromPeer, List<Peer> peers) {
        if (!isRunning()) {
            return;
        }
        if (fromPeer == this.downloadingPeer) {
            lastRelayTime = System.currentTimeMillis();
        }
        if (peers.size() > MaxPeerCount) {
            peers = peers.subList(0, MaxPeerCount);
        }
        addRelayedPeers(fromPeer, peers);
    }

    public void relayedTransaction(final Peer fromPeer, final Tx tx, final boolean isConfirmed) {
        relayedTransaction(fromPeer, tx, isConfirmed, null);
    }

    boolean registerTx(Tx tx, Tx.TxNotificationType type, boolean isConfirmed) {
        return AddressManager.getInstance().registerTx(tx, type, isConfirmed);
    }

    void relayedTransaction(final Peer fromPeer, final Tx tx, final boolean isConfirmed, final Block filteredBlock) {
        if (!isRunning()) {
            return;
        }
        if (fromPeer == downloadingPeer) {
            lastRelayTime = System.currentTimeMillis();
        }
        executor.submitRelay(new Runnable() {
            @Override
            public void run() {
                if (!isCurrentPeer(fromPeer)) return;
                if (filteredBlock != null) {
                    Block parent = BlockChain.getInstance().getBlock(filteredBlock.getBlockPrev());
                    if (parent == null && AbstractDb.blockProvider.getMainChainBlock(filteredBlock.getBlockHash()) == null) return;
                    if (!verifyRelayedBlocks(Collections.singletonList(filteredBlock), fromPeer)) return;
                    if (parent != null) filteredBlock.verifyDifficultyFromPreviousBlock(parent);
                    if (!isCurrentPeer(fromPeer)) return;
                }
                if (registerTx(tx, Tx.TxNotificationType.txReceive, isConfirmed)) {
                    boolean isAlreadyInDb = AbstractDb.txProvider.isExist(tx.getTxHash());

                    // Keep recording receipts even when the parsed copy cannot be served to peers.
                    if (tx.hasRequiredWitnesses()) {
                        publishedTx.putIfAbsent(new Sha256Hash(tx.getTxHash()), tx);
                    }

                    // keep track of how many peers relay a tx, this indicates how likely it is
                    // to be
                    // confirmed in future blocks
                    if (txRelays.get(new Sha256Hash(tx.getTxHash())) == null) {
                        txRelays.put(new Sha256Hash(tx.getTxHash()), new HashSet<Peer>());
                    }

                    long count = txRelays.get(new Sha256Hash(tx.getTxHash())).size();
                    txRelays.get(new Sha256Hash(tx.getTxHash())).add(fromPeer);
                    if (txRelays.get(new Sha256Hash(tx.getTxHash())).size() > count) {
                        tx.sawByPeer();
                    }

                    if (!isAlreadyInDb) {
                        requestBloomFilterRecalculate();

                        for (Peer p : getConnectedPeers()) {
                            p.sendFilterLoadMessage(bloomFilterForPeer(p));
                        }
                    }

                    // after adding addresses to the filter, re-request upcoming blocks that were
                    // requested using the old one
                    if (downloadingPeer != null && BlockChain.getInstance().lastBlock != null) {
                        downloadingPeer.refetchBlocksFrom(new Sha256Hash(BlockChain.getInstance()
                                .lastBlock.getBlockHash()));
                    }
                }
            }
        });
    }

    // Rolling back a restored tip unconfirms its transactions. Headers alone cannot reconfirm them.
    private boolean needsFilteredBlocks() {
        return filteredReplayTarget > 0 || doneSyncFromSPV();
    }

    private void requestChainFrom(Peer peer) {
        List<byte[]> locators = BlockChain.getInstance().getBlockLocatorArray();
        if (needsFilteredBlocks()) {
            peer.sendGetBlocksMessage(locators, null);
        } else {
            peer.sendGetHeadersMessage(locators, null);
        }
    }

    private void requestMoreFilteredBlocks(Peer peer, Block lastReceived) {
        if (needsFilteredBlocks() && (downloadingPeer == null || downloadingPeer == peer)) {
            peer.sendGetBlocksMessage(Arrays.asList(lastReceived.getBlockHash(),
                    BlockChain.getInstance().getBlockLocatorArray().get(0)), null);
        }
    }

    private void finishFilteredBlock(Peer fromPeer, Block block) {
        Sha256Hash hash = new Sha256Hash(block.getBlockHash());
        fromPeer.finishedBlockRequest(hash);
        for (Peer peer : getConnectedPeers()) {
            if (peer != fromPeer) peer.resolveDeferredBlock(hash);
        }
    }

    private void reconsiderSyncTarget(Peer peer) {
        Peer target = syncTarget;
        if (peer != target && (target == null || target.state != Peer.State.Connected
                || peer.compareChainWork(target) > 0)) {
            syncWithVerifiedPeer(peer, false);
        }
    }

    private void finishDownloadIfCaughtUp() {
        Peer peer = downloadingPeer;
        if (peer == null || !peer.getSynchronising() || peer.state != Peer.State.Connected
                || peer.checkingHeaders() || peer.needsHeaderRefresh) return;
        Block local = BlockChain.getInstance().getLastBlock();
        Block target = peer.verifiedHeaders().tip();
        if (local == null || local.getBlockNo() < target.getBlockNo()) return;
        if (!Arrays.equals(local.getBlockHash(), target.getBlockHash())
                && AbstractDb.blockProvider.getMainChainBlock(target.getBlockHash()) == null) return;
        peer.setSynchronising(false);
        syncStopped();
        peer.sendGetAddrMessage();
        if (!doneSyncFromSPV()) {
            AbstractApp.notificationService.sendBroadcastSyncSPVFinished(true);
        }
    }

    private Peer bestVerifiedPeer() {
        Peer best = null;
        for (Peer candidate : getConnectedPeers()) {
            if (candidate.state != Peer.State.Connected || candidate.needsHeaderRefresh
                    || (candidate != downloadingPeer && candidate.checkingHeaders())) continue;
            int work = best == null ? 1 : candidate.compareChainWork(best);
            if (work > 0 || (work == 0 && preferOnEqualWork(candidate, best))) {
                best = candidate;
            }
        }
        return best;
    }

    private boolean preferOnEqualWork(Peer candidate, Peer best) {
        if (candidate == downloadingPeer || best == downloadingPeer) return candidate == downloadingPeer;
        if (candidate == syncTarget || best == syncTarget) return candidate == syncTarget;
        long ping = candidate.pingTime, bestPing = best.pingTime;
        return ping > 0 && (bestPing <= 0 || ping < bestPing);
    }

    // A connected peer can legitimately switch tips. Verify its new proof before changing wallet history.
    private boolean verifyRelayedBlocks(List<Block> blocks, Peer peer) {
        if (peer.state != Peer.State.Connected || peer.checkingHeaders()) return false;
        if (peer.needsHeaderRefresh) {
            blocks.get(0).verifyHeader();
            peer.requestRelayHeaderCheck();
            return false;
        }
        Peer best = bestVerifiedPeer();
        if (best == null) return false;
        BlockChain chain = BlockChain.getInstance();
        Block localTip = chain.getLastBlock();
        MainnetHeaders proof = peer.verifiedHeaders();
        Block parent = localTip;
        int height = parent == null ? 0 : parent.getBlockNo();
        for (Block block : blocks) {
            if (parent == null || !Arrays.equals(block.getBlockPrev(), parent.getBlockHash())) {
                parent = chain.getBlock(block.getBlockPrev());
                if (parent != null) {
                    height = parent.getBlockNo();
                } else {
                    // The oldest retained main-chain block can be replayed after its parent was pruned.
                    Block stored = AbstractDb.blockProvider.getMainChainBlock(block.getBlockHash());
                    if (stored == null) {
                        if (localTip != null && localTip.getBlockNo() >= proof.firstHeight) {
                            block.verifyHeader();
                            peer.requestRelayHeaderCheck();
                        } else {
                            requestChainFrom(peer);
                        }
                        return false;
                    }
                    height = stored.getBlockNo() - 1;
                }
            }
            if (!proof.matches(block.getBlockPrev(), height) || !proof.matches(block.getBlockHash(), height + 1)) {
                block.verifyHeader();
                peer.requestRelayHeaderCheck();
                return false;
            }
            MainnetHeaders bestProof = best.verifiedHeaders();
            if (best != peer && (!bestProof.matches(block.getBlockPrev(), height)
                    || !bestProof.matches(block.getBlockHash(), height + 1))) {
                if (height + 1 > proof.tip().getBlockNo()) peer.requestRelayHeaderCheck();
                return false;
            }
            if (localTip != null && height + 1 >= proof.firstHeight && height < localTip.getBlockNo()
                    && AbstractDb.blockProvider.getMainChainBlock(block.getBlockHash()) == null) {
                if (height + 1 > proof.tip().getBlockNo()) peer.requestRelayHeaderCheck();
                return false;
            }
            parent = block;
            height++;
        }
        return true;
    }

    public void relayedBlockHeadersForMainChain(final Peer fromPeer, final List<Block> blocks) {
        if (!isRunning()) {
            return;
        }
        if (blocks == null || blocks.size() == 0) {
            return;
        }
        if (fromPeer == downloadingPeer) {
            lastRelayTime = System.currentTimeMillis();
        }
        executor.submitRelay(new Runnable() {
            @Override
            public void run() {
                if (!isCurrentPeer(fromPeer)) return;
                Block oldLastBlock = BlockChain.getInstance().getLastBlock();
                // do not need earliest time
//                ArrayList<Block> blocksToRelay = new ArrayList<Block>();
//                for (Block block : blocks) {
//                    if ((block.getTxHashes() == null || block.getTxHashes().size() == 0) && block
//                            .getBlockTime() - new Date().getTime() / 1000 + 60 * 60 * 24 * 7 >
//                            earliestKeyTime) {
//                        continue;
//                    } else {
//                        if (!blocksToRelay.contains(block)) {
//                            blocksToRelay.add(block);
//                        }
//                    }
//                }
                try {
                    if (!verifyRelayedBlocks(blocks, fromPeer)) return;
                    if (needsFilteredBlocks()) {
                        // A late header response can update the proof. Only filtered blocks advance the wallet.
                        long previousHeight = fromPeer.getVersionLastBlockHeight();
                        for (Block block : blocks) fromPeer.recordAcceptedHeader(block);
                        if (fromPeer.getVersionLastBlockHeight() > previousHeight) {
                            syncWithVerifiedPeer(fromPeer, false);
                        }
                        return;
                    }
                    int relayedCount = BlockChain.getInstance().relayedBlockHeadersForMainChain
                            (blocks);
                    if (relayedCount == blocks.size()) {
                        // The accepted count includes headers already on the wallet's main chain.
                        boolean advanced = oldLastBlock == null || getLastBlockHeight() > oldLastBlock.getBlockNo();
                        if (advanced) {
                            fromPeer.recordWalletProgress();
                            resetHeaderRetry();
                        }
                        boolean wasDownloading = fromPeer == downloadingPeer && fromPeer.getSynchronising();
                        for (Block block : blocks) fromPeer.recordAcceptedHeader(block);
                        rememberHeaders(fromPeer);
                        reconsiderSyncTarget(fromPeer);
                        if (wasDownloading && fromPeer == downloadingPeer
                                && getLastBlockHeight() < fromPeer.getVersionLastBlockHeight()) {
                            if (advanced) {
                                fromPeer.sendGetHeadersMessage(Arrays.asList(blocks.get(blocks.size() - 1).getBlockHash(),
                                        blocks.get(0).getBlockHash()), null);
                            } else if (!retriedHeaderDownload) {
                                retriedHeaderDownload = true;
                                requestChainFrom(fromPeer);
                            } else {
                                log.info("Peer {} repeated known headers, disconnecting", fromPeer.getPeerAddress());
                                fromPeer.disconnect();
                                return;
                            }
                        }
                        log.info("Peer {} relay {} block headers OK, last block No.{}, " +
                                "" + "total block: {}", fromPeer.getPeerAddress().getHostAddress
                                (), relayedCount, BlockChain.getInstance().getLastBlock()
                                .getBlockNo(), BlockChain.getInstance().getBlockCount());
                        finishDownloadIfCaughtUp();
                    } else {
                        abandonPeer(fromPeer);
                        log.info("Peer {} relay {}/{} block headers. drop this peer",
                                fromPeer.getPeerAddress().getHostAddress(), relayedCount,
                                blocks.size());
                    }
                } catch (Exception e) {
                    abandonPeer(fromPeer);
                    log.warn("Peer {} relay block Error. Drop it",
                            fromPeer.getPeerAddress().getHostAddress());
                }
                sendSyncProgress();
                if (oldLastBlock != null && BlockChain.getInstance().getLastBlock() != null &&
                        oldLastBlock.getBlockNo() != BlockChain.getInstance().getLastBlock()
                                .getBlockNo()) {
                    AbstractApp.notificationService.sendLastBlockChange();
                }
            }
        });
    }

    public void relayedBlock(final Peer fromPeer, final Block block) {
        relayedBlock(fromPeer, block, false);
    }

    void relayedBlock(final Peer fromPeer, final Block block, final boolean requestMore) {
        if (!isRunning()) {
            return;
        }
        if (block == null) {
            return;
        }
        if (fromPeer == downloadingPeer) {
            lastRelayTime = System.currentTimeMillis();
        }
        // do not need earliest time
//        if ((block.getTxHashes() == null || block.getTxHashes().size() == 0) && block
//                .getBlockTime() - new Date().getTime() / 1000 + 60 * 60 * 24 * 7 >
//                earliestKeyTime) {
//            return;
//        }

        // track the observed bloom filter false positive rate using a low pass filter to smooth
        // out variance
        if (fromPeer == downloadingPeer && block.getTxHashes() != null && block.getTxHashes()
                .size() > 0) {
            // 1% low pass filter, also weights each block by total transactions,
            // using 400 tx per block as typical
            filterFpRate = filterFpRate * (1.0 - 0.01 * block.getTxHashes().size() / 400) + 0.01
                    * block.getTxHashes().size() / 400;

            // todo: do not check bloom filter now. may be it's useful
        }

        executor.submitRelay(new Runnable() {
            @Override
            public void run() {
                if (!isCurrentPeer(fromPeer)) return;
                Block oldLastBlock = BlockChain.getInstance().lastBlock;
                try {
                    if (!verifyRelayedBlocks(Collections.singletonList(block), fromPeer)) {
                        fromPeer.deferBlockRequest(block);
                        return;
                    }
                    if (BlockChain.getInstance().relayedBlock(block)) {
                        if (oldLastBlock != null && getLastBlockHeight() > oldLastBlock.getBlockNo()) {
                            fromPeer.recordWalletProgress();
                            if (!doneSyncFromSPV()) resetHeaderRetry();
                        }
                        fromPeer.recordAcceptedHeader(block);
                        rememberHeaders(fromPeer);
                        reconsiderSyncTarget(fromPeer);
                        if (block.getTxHashes() != null) {
                            setBlockHeightForTxs(block.getBlockNo(), block.getTxHashes());
                        }
                        finishFilteredBlock(fromPeer, block);
                        if (requestMore) requestMoreFilteredBlocks(fromPeer, block);
                        finishDownloadIfCaughtUp();
                    } else {
                        abandonPeer(fromPeer);
                        log.warn("Peer {} relay block {} failed, drop this peer",
                                fromPeer.getPeerAddress().getHostAddress(),
                                Utils.hashToString(block.getBlockHash()));
                    }
                } catch (VerificationException e) {
                    abandonPeer(fromPeer);
                    log.warn("Peer {} relay block {} error, drop this peer",
                            fromPeer.getPeerAddress().getHostAddress(),
                            Utils.hashToString(block.getBlockHash()));
                }
                sendSyncProgress();


                if (block == BlockChain.getInstance().lastBlock && BlockChain.getInstance()
                        .singleBlocks.get(block.getBlockHash()) != null) {
                    Block b = BlockChain.getInstance().singleBlocks.get(block.getBlockHash());
                    BlockChain.getInstance().singleBlocks.remove(block.getBlockHash());
                    relayedBlock(fromPeer, b);
                }

                if (oldLastBlock != null && BlockChain.getInstance().getLastBlock() != null &&
                        oldLastBlock.getBlockNo() != BlockChain.getInstance().getLastBlock()
                                .getBlockNo()) {
                    Block lastBlock = BlockChain.getInstance().getLastBlock();
                    log.info("Peer {} relay new best block No.{}, hash: {}, txs: {}",
                            fromPeer.getPeerAddress().getHostAddress(), lastBlock.getBlockNo(),
                            Utils.hashToString(lastBlock.getBlockHash()),
                            lastBlock.getTxHashes() == null ? 0 : lastBlock.getTxHashes().size());
                    AbstractApp.notificationService.sendLastBlockChange();
                }
            }
        });
    }

    public void relayedBlocks(final Peer fromPeer, final List<Block> blocks) {
        relayedBlocks(fromPeer, blocks, false);
    }

    void relayedBlocks(final Peer fromPeer, final List<Block> blocks, final boolean requestMore) {
        if (!isRunning()) {
            return;
        }
        if (blocks == null || blocks.size() == 0) {
            return;
        }
        final List<Block> blockList = new ArrayList<Block>();
        blockList.addAll(blocks);

        if (fromPeer == downloadingPeer) {
            lastRelayTime = System.currentTimeMillis();
        } else {
            return;
        }
        executor.submitRelay(new Runnable() {
            @Override
            public void run() {
                if (!isCurrentPeer(fromPeer)) return;
                // todo:
                // track the observed bloom filter false positive rate using a low pass filter to
                // smooth out variance

                try {
                    if (!verifyRelayedBlocks(blockList, fromPeer)) {
                        for (Block block : blockList) fromPeer.deferBlockRequest(block);
                        return;
                    }
                    long previousHeight = getLastBlockHeight();
                    int relayedCnt = BlockChain.getInstance().relayedBlocks(blockList);
                    if (relayedCnt > 0) {
                        if (getLastBlockHeight() > previousHeight) {
                            fromPeer.recordWalletProgress();
                            if (!doneSyncFromSPV()) resetHeaderRetry();
                        }
                        for (Block block : blockList) {
                            removeConfirmedTransactions(block.getTxHashes());
                            fromPeer.recordAcceptedHeader(block);
                            finishFilteredBlock(fromPeer, block);
                        }
                        rememberHeaders(fromPeer);
                        reconsiderSyncTarget(fromPeer);
                        if (requestMore) requestMoreFilteredBlocks(fromPeer, blockList.get(blockList.size() - 1));
                        log.info("Peer {} relay {} block OK, last block No.{}, total block: {}",
                                fromPeer.getPeerAddress().getHostAddress(), relayedCnt,
                                BlockChain.getInstance().getLastBlock().getBlockNo(),
                                BlockChain.getInstance().getBlockCount());
                        sendSyncProgress();
                        finishDownloadIfCaughtUp();

                        if (BlockChain.getInstance().singleBlocks.get(BlockChain.getInstance()
                                .getLastBlock().getBlockHash()) != null) {
                            Block b = BlockChain.getInstance().singleBlocks.get(BlockChain
                                    .getInstance().getLastBlock().getBlockHash());
                            BlockChain.getInstance().singleBlocks.remove(BlockChain.getInstance()
                                    .getLastBlock().getBlockHash());
                            relayedBlock(fromPeer, b);
                        }

                        log.info("Peer {} relay new best block No.{}, hash: {}, txs: {}",
                                fromPeer.getPeerAddress().getHostAddress(),
                                BlockChain.getInstance().getLastBlock().getBlockNo(),
                                Utils.hashToString(BlockChain.getInstance().getLastBlock()
                                        .getBlockHash()), BlockChain.getInstance().getLastBlock()
                                        .getTxHashes() == null ? 0 : BlockChain.getInstance()
                                        .getLastBlock().getTxHashes().size());
                        AbstractApp.notificationService.sendLastBlockChange();
                    } else {
                        abandonPeer(fromPeer);
                        log.info("Peer {} relay {}/{} block. drop this peer",
                                fromPeer.getPeerAddress().getHostAddress(), relayedCnt,
                                blocks.size());
                    }
                } catch (Exception e) {
                    abandonPeer(fromPeer);
                    log.warn("Peer {} relay block Error. Drop it",
                            fromPeer.getPeerAddress().getHostAddress());
                }
            }
        });
    }

    public Tx requestedTransaction(final Peer byPeer, final byte[] txHash) {
        if (!isRunning()) {
            return null;
        }
        final Sha256Hash hash = new Sha256Hash(txHash);
        final Tx tx = publishedTx.get(hash);
        // A disconnect can change the socket state while this request waits in the peer queue.
        if (tx != null && byPeer.state == Peer.State.Connected) {
            requestBloomFilterRecalculate();
            executor.submitRelay(new Runnable() {
                @Override
                public void run() {
                    if (!isCurrentPeer(byPeer) || publishedTx.get(hash) != tx) return;
                    // A request acknowledges the announcement, not a block confirmation.
                    PublishAttempt attempt = publishTimeouts.get(hash);
                    if (attempt != null && attempt.participants.contains(byPeer)) {
                        cancelPublishTimeout(hash);
                    }
                    if (txRelays.get(hash) == null) txRelays.put(hash, new HashSet<Peer>());
                    if (txRelays.get(hash).add(byPeer)) {
                        tx.sawByPeer();
                    }
                }
            });
        }
        return tx;
    }

    public BloomFilter bloomFilterForPeer(Peer peer) {
        synchronized (bloomFilterLock) {
            if (!isRunning()) return null;
            BloomFilter filter = getBloomFilter();
            filterFpRate = filter.getFalsePositiveRate(bloomFilterElementCount);
            filterUpdateHeight = getLastBlockHeight();
            return filter;
        }
    }

    public void publishTransaction(final Tx tx) throws PublishUnsignedTxException {
        if (!tx.isSigned() || !tx.hasRequiredWitnesses()) {
            throw new PublishUnsignedTxException();
        }

        registerTx(tx, Tx.TxNotificationType.txSend, false);
        final Sha256Hash hash = new Sha256Hash(tx.getTxHash());
        publishedTx.put(hash, tx);

        executor.submit(new Runnable() {
            @Override
            public void run() {
                // A new session re-announces publishedTx when its peers finish verification.
                // A block may have confirmed this transaction while the announcement was queued.
                if (!isRunning() || pendingPeerCleanups.get() != 0 || publishedTx.get(hash) != tx) return;
                cancelPublishTimeout(hash);
                List<Peer> participants = new ArrayList<Peer>();
                for (Peer peer : getConnectedPeers()) {
                    if (peer.announceTransaction(hash)) participants.add(peer);
                }
                if (participants.isEmpty()) return;
                schedulePublishTimeout(hash, participants);
                if (isOnlyBroadcasting()) return;
                // Append only to peers that were just sent this txid. A full filterload
                // would replace outpoints the peer has learned since the previous load.
                for (Peer peer : participants) {
                    if (!isCurrentPeer(peer)) continue;
                    try {
                        peer.watchPayment(hash);
                    } catch (NotYetConnectedException e) {
                        log.debug("Peer disconnected while updating payment filter", e);
                    }
                }
            }
        });
    }

    // New HD paths can be added while the existing peers are already filtering transactions.
    public void refreshBloomFilterAndMempool() {
        if (!isRunning()) return; // start() builds a fresh filter on the next connection.
        executor.submit(new Runnable() {
            @Override
            public void run() {
                requestBloomFilterRecalculate();
                for (Peer peer : getConnectedPeers()) {
                    if (peer.state != Peer.State.Connected) continue;
                    BloomFilter filter = bloomFilterForPeer(peer);
                    if (filter == null) return;
                    try {
                        peer.refreshBloomFilterAndMempool(filter);
                    } catch (NotYetConnectedException e) {
                        log.debug("Peer disconnected while updating bloom filter", e);
                    }
                }
            }
        });
    }

    public void requestBloomFilterRecalculate() {
        synchronized (bloomFilterLock) {
            bloomFilter = null;
            cachedPendingSendHashes = null;
        }
    }

    private BloomFilter getBloomFilter() {
        // Deletion and rollback can change the wallet without a publish callback.
        // Watch stripped SegWit sends too, without making them available for relay.
        Set<Sha256Hash> pendingSendHashes = AbstractDb.txProvider.getPendingSendHashes();
        if (bloomFilter == null || !pendingSendHashes.equals(cachedPendingSendHashes)) {

            filterUpdateHeight = getLastBlockHeight();
            filterFpRate = BloomFilter.DEFAULT_BLOOM_FILTER_FP_RATE;

            // A disconnect may clear the download peer while the network thread builds the filter.
            Peer download = downloadingPeer;
            if (download != null && filterUpdateHeight + 500 < download.getVersionLastBlockHeight()) {
                filterFpRate = BloomFilter.BLOOM_REDUCED_FALSEPOSITIVE_RATE; // lower false
                // positive rate during chain sync
            } else if (download != null && filterUpdateHeight < download
                    .getVersionLastBlockHeight()) { // partially
                // lower fp rate if we're nearly synced
                filterFpRate -= (BloomFilter.DEFAULT_BLOOM_FILTER_FP_RATE - BloomFilter
                        .BLOOM_REDUCED_FALSEPOSITIVE_RATE) * (download
                        .getVersionLastBlockHeight() - filterUpdateHeight) / BitherjSettings
                        .BLOCK_DIFFICULTY_INTERVAL;
            }

            List<Out> outs = new ArrayList<Out>();
            for (Out out : AbstractDb.txProvider.getOuts()) {
                if (AddressManager.getInstance().getAddressHashSet().contains(out.getOutAddress()
                )) {
                    outs.add(out);
                }
            }
            List<Address> addresses = AddressManager.getInstance().getAllAddresses();
            int desktopHDMElementCount = 0;
            if (AddressManager.getInstance().hasDesktopHDMKeychain()) {
                DesktopHDMKeychain desktopHDMKeychain =
                        AddressManager.getInstance().getDesktopHDMKeychains().get(0);
                desktopHDMElementCount = desktopHDMKeychain.elementCountForBloomFilter();

            }
            bloomFilterElementCount = addresses.size() * 2 + outs.size() + pendingSendHashes.size() + (AddressManager
                    .getInstance().hasHDAccountHot() ? AddressManager.getInstance().getHDAccountHot()
                    .elementCountForBloomFilter() : 0) + (AddressManager.getInstance()
                    .hasHDAccountMonitored() ? AddressManager.getInstance().getHDAccountMonitored
                    ().elementCountForBloomFilter() : 0) + desktopHDMElementCount + 100;

            BloomFilter filter = new BloomFilter(bloomFilterElementCount, filterFpRate, tweak,
                    BloomFilter.BloomUpdate.UPDATE_ALL);
            for (Sha256Hash hash : pendingSendHashes) filter.insert(hash.getBytes());

            for (Address address : addresses) { // add addresses to watch for any tx receiveing
                // money to the wallet
                byte[] pub = address.getPubKey();
                if (pub != null && !filter.contains(pub)) {
                    filter.insert(pub);
                }
                if (pub != null) {
                    byte[] hash = Utils.sha256hash160(pub);
                    if (hash != null && !filter.contains(hash)) {
                        filter.insert(hash);
                    }
                }
            }

            for (Out out : outs) {
                byte[] outpoint = out.getOutpointData();
                if (!filter.contains(outpoint)) {
                    filter.insert(outpoint);
                }
            }

            if (AddressManager.getInstance().hasHDAccountHot()) {
                AddressManager.getInstance().getHDAccountHot().addElementsForBloomFilter(filter);
            }

            if (AddressManager.getInstance().hasHDAccountMonitored()) {
                AddressManager.getInstance().getHDAccountMonitored().addElementsForBloomFilter(filter);
            }

            if (AddressManager.getInstance().hasDesktopHDMKeychain()) {
                DesktopHDMKeychain desktopHDMKeychain = AddressManager.getInstance().getDesktopHDMKeychains().get(0);
                desktopHDMKeychain.addElementsForBloomFilter(filter);
            }
            cachedPendingSendHashes = pendingSendHashes;
            bloomFilter = filter;
        }
        return bloomFilter;
    }

    public boolean doneSyncFromSPV() {
        return AbstractApp.bitherjSetting.getBitherjDoneSyncFromSpv();
    }

    private void sendConnectedChangeBroadcast() {
        AbstractApp.notificationService.sendConnectedChangeBroadcast(ConnectedChangeBroadcast,
                isConnected());
        log.info("peer manager connected changed to " + isConnected());
    }

    private void sendPeerCountChangeNotification() {
        AbstractApp.notificationService.sendBroadcastPeerState(connectedPeers.size());
    }

    public Peer getDownloadingPeer() {
        return downloadingPeer;
    }

    /** Called from a background worker when a user opens a confirmed receipt with missing inputs. */
    public List<In> lookupWitnessInputs(Tx receipt) {
        if (!isRunning()) return Collections.emptyList();
        return WitnessAddressLookup.lookup(receipt, getConnectedPeers(), AbstractDb.blockProvider, AbstractDb.txProvider);
    }

    public long getVerifiedSyncHeight() {
        Peer target = syncTarget;
        if (!isConnected() || refreshingStandby != null || target == null || !isCurrentPeer(target)
                || target.state != Peer.State.Connected || target.checkingHeaders() || target.needsHeaderRefresh) return -1;
        return target.getVersionLastBlockHeight();
    }

    public boolean isWaitingForBlocks() {
        Peer target = syncTarget;
        return synchronizing || (target != null && target.hasPendingBlockRequests());
    }

    public int waitingTaskCount() {
        if (executor == null || executor.getQueue() == null) {
            return 0;
        }
        return executor.getQueue().size();
    }

    static class PeerManagerExecutorService extends ThreadPoolExecutor {
        private static final int TaskCapacity = 5000;
        private static final int TaskCapacityWaitForRoom = 2000;
        private ReentrantLock executeLock = new ReentrantLock();
        private Condition fullCondition = executeLock.newCondition();
        private volatile boolean isWaiting = false;
        private volatile Thread worker;

        public PeerManagerExecutorService() {
            super(1, 1, 0L, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<Runnable>());
        }

        @Override protected void beforeExecute(Thread thread, Runnable task) {
            super.beforeExecute(thread, task);
            worker = thread;
        }

        // Only throttle incoming relay data. Lifecycle callbacks and tasks posted by
        // the single worker must be able to enqueue without waiting for that worker.
        void submitRelay(Runnable command) {
            if (getQueue().size() >= TaskCapacity && Thread.currentThread() != worker) {
                executeLock.lock();
                try {
                    while (getQueue().size() >= TaskCapacity - TaskCapacityWaitForRoom) {
                        isWaiting = true;
                        fullCondition.await();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    executeLock.unlock();
                }
            }
            submit(command);
        }

        protected void afterExecute(Runnable r, Throwable t) {
            super.afterExecute(r, t);
            long completed = getCompletedTaskCount();
            int waiting = getQueue().size();
//            log.info("PeerManagerExecutor finished " + completed + " " +
//                    "tasks, " + waiting + " tasks remaining");
            if (t == null && r instanceof Future<?>) {
                try {
                    Future<?> future = (Future<?>) r;
                    if (future.isDone()) {
                        future.get();
                    }
                } catch (CancellationException ce) {
                    t = ce;
                } catch (ExecutionException ee) {
                    t = ee.getCause();
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt(); // ignore/reset
                }
            }
            if (t != null && t.getMessage() != null && t.getMessage().length() > 0) {
                log.error("exception in PeerManager: " + t.getMessage());
            }
            if (isWaiting && waiting < TaskCapacity - TaskCapacityWaitForRoom) {
                executeLock.lock();
                try {
                    isWaiting = false;
                    fullCondition.signalAll();
                } finally {
                    executeLock.unlock();
                }
            }
        }

        @Override
        protected void finalize() {
            super.shutdown();
        }
    }

    public static final class PublishUnsignedTxException extends Exception {

    }

    private void syncTimeout() {
        if (downloadingPeer != null && downloadingPeer.checkingHeaders()) {
            // The header request has its own socket timeout.
            scheduleTimeoutTimer(BitherjSettings.PROTOCOL_TIMEOUT);
            return;
        }
        long elapsed = doneSyncFromSPV() ? System.currentTimeMillis() - lastRelayTime
                : TimeUnit.NANOSECONDS.toMillis(nanoTime() - lastHeaderProgressNanos);
        if (elapsed < BitherjSettings.PROTOCOL_TIMEOUT) {
            scheduleTimeoutTimer(BitherjSettings.PROTOCOL_TIMEOUT - elapsed);
        } else {
            if (downloadingPeer != null) {
                log.warn("{} chain sync time out", downloadingPeer.getPeerAddress()
                        .getHostAddress());
                downloadingPeer.disconnect();
            }
        }
        sendSyncProgress();
    }

    private void cancelTimeoutTimer() {
        if (syncTimeOutTimer != null) {
            syncTimeOutTimer.cancel();
            syncTimeOutTimer = null;
        }
    }

    Timer newSyncTimer() {
        return new Timer();
    }

    private void scheduleTimeoutTimer(long delay) {
        cancelTimeoutTimer();
        final Timer timer = newSyncTimer();
        syncTimeOutTimer = timer;
        timer.schedule(new TimerTask() {
            @Override
            public void run() {
                // Process earlier relays first. A restart or handoff may have replaced this timer.
                executor.submit(() -> {
                    if (syncTimeOutTimer == timer && isCurrentPeer(downloadingPeer)) syncTimeout();
                });
            }
        }, delay);
    }


    private void cancelPublishTimeout(Sha256Hash hash) {
        PublishAttempt attempt = publishTimeouts.remove(hash);
        if (attempt != null) attempt.timeout.cancel();
    }

    private synchronized void schedulePublishTimeout(final Sha256Hash hash, List<Peer> peers) {
        if (!isRunning() || pendingPeerCleanups.get() != 0) return;
        TimerTask timeout = new TimerTask() {
            @Override
            public void run() {
                final TimerTask expired = this;
                executor.submit(new Runnable() {
                    @Override public void run() {
                        // cancel() cannot retract a callback that is already in the executor.
                        PublishAttempt attempt = publishTimeouts.get(hash);
                        if (attempt == null || attempt.timeout != expired) return;
                        publishTimeouts.remove(hash);
                        for (Peer peer : attempt.participants) {
                            if (isCurrentPeer(peer) && peer.state == Peer.State.Connected) peer.disconnect();
                        }
                    }
                });
            }
        };
        publishTimeouts.put(hash, new PublishAttempt(timeout, peers));
        peerTimer.schedule(timeout, BitherjSettings.PROTOCOL_TIMEOUT);
    }

    private void sendSyncProgress() {
        long lastBlockHeight = getLastBlockHeight();
        if (downloadingPeer == null) {
            AbstractApp.notificationService.sendBroadcastProgressState(-2, -2);
        } else if (synchronizing && syncStartHeight > 0 && lastBlockHeight >=
                syncStartHeight && lastBlockHeight <= downloadingPeer.getVersionLastBlockHeight()) {
            double progress = (double) (lastBlockHeight - syncStartHeight) / (double) (downloadingPeer.getVersionLastBlockHeight() -
                    syncStartHeight);
            AbstractApp.notificationService.sendBroadcastProgressState(progress, downloadingPeer.getVersionLastBlockHeight() - lastBlockHeight);
        } else {
            AbstractApp.notificationService.sendBroadcastProgressState(-1, -1);
        }
    }

    private int getMaxPeerConnect() {
        if (AbstractApp.bitherjSetting.isApplicationRunInForeground()) {
            return BitherjSettings.MaxPeerConnections;
        } else {
            return BitherjSettings.MaxPeerBackgroundConnections;
        }
    }

    public boolean isSynchronizing() {
        return synchronizing;
    }

    public boolean isOnlyBroadcasting() {
        return this.onlyBroadcasting;
    }

    public void setOnlyBroadcasting(boolean onlyBroadcasting) {
        this.onlyBroadcasting = onlyBroadcasting;
    }

    public void onDestroy() {
        stop();
        peerTimer.cancel();
        instance = null;
        NioClientManager.instance().onDestroy();
    }
}
