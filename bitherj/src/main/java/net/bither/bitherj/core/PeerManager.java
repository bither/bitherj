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
import net.bither.bitherj.utils.DnsDiscovery;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.Utils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

public class PeerManager {

    public static final String ConnectedChangeBroadcast = PeerManager.class.getPackage().getName
            () + ".peer_manager_connected_change";
    private static final Logger log = LoggerFactory.getLogger(PeerManager.class);
    private static final int MAX_CONNECT_FAILURE_COUNT = 6;

    private static final int MaxPeerCount = 100;
    private static final int MaxConnectFailure = 20;

    private static Object newInstanceLock = new Object();

    private static PeerManager instance;

    private PeerManagerExecutorService executor;

    private AtomicBoolean running;
    private AtomicBoolean connected;

    private long tweak, syncStartHeight, filterUpdateHeight;
    private long lastRelayTime;
//    public long earliestKeyTime;

    private BloomFilter bloomFilter;
    private int bloomFilterElementCount;
    private double filterFpRate;

    private int connectFailure;
    private final Set<Peer> connectedPeers;
    private final HashSet<Peer> abandonPeers;
    private final HashMap<Sha256Hash, HashSet<Peer>> txRelays;
    private final HashMap<Sha256Hash, Tx> publishedTx;

    private volatile boolean synchronizing;
    private Peer downloadingPeer;
    // A caught-up wallet can have a verified sync target without an active download.
    private volatile Peer syncTarget;
    private volatile Peer refreshingStandby;
    private volatile MainnetHeaders cachedHeaders;
    private boolean resumeLoaded;
    private String savedRecord;

    MainnetHeaders cachedHeaders() {
        return cachedHeaders;
    }

    // Called on the manager executor before opening sockets, never on the UI thread.
    private void restoreHeaders() {
        if (resumeLoaded) return;
        resumeLoaded = true;
        try {
            String record = AbstractApp.bitherjSetting.getMainnetResumeRecord();
            if (record == null || record.length() != 200) return;
            MainnetHeaders restored = MainnetHeaders.restore(Utils.hexStringToByteArray(record), AbstractDb.blockProvider);
            if (restored != null && cachedHeaders == null) {
                cachedHeaders = restored;
                savedRecord = record;
            }
        } catch (RuntimeException e) {
            log.warn("Ignoring unusable mainnet resume record", e);
        }
    }

    private void rememberHeaders(Peer peer) {
        MainnetHeaders proof = peer.verifiedHeaders();
        if (cachedHeaders == null || proof.compareWork(cachedHeaders) > 0) cachedHeaders = proof;
        try {
            byte[] bytes = proof.resumeRecord(BlockChain.getInstance().getLastBlock());
            if (bytes == null) return;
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
    private HashMap<Sha256Hash, Timer> publishTxTimeoutTimers;

    private boolean onlyBroadcasting = false;
    private String customPeerDnsOrIp;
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
        running = new AtomicBoolean(false);
        connected = new AtomicBoolean(false);
        connectedPeers = Collections.synchronizedSet(new HashSet<Peer>());
        abandonPeers = new HashSet<Peer>();
        txRelays = new HashMap<Sha256Hash, HashSet<Peer>>();
        publishedTx = new HashMap<Sha256Hash, Tx>();
        tweak = new Random().nextLong();
//        earliestKeyTime = new Date().getTime() / 1000;//TODO how to set this field
        executor = new PeerManagerExecutorService();
        initPublishedTx();
    }

    private void initPublishedTx() {
        for (Tx tx : AbstractDb.txProvider.getPublishedTxs()) {
            if (tx.getBlockNo() == Tx.TX_UNCONFIRMED) {
                publishedTx.put(new Sha256Hash(tx.getTxHash()), tx);
            }
        }

    }

    public boolean isConnected() {
        return connected.get();
    }

    public boolean isRunning() {
        return running.get();
    }

    public void start() {
        if (!running.getAndSet(true)) {
            syncTarget = null;
            refreshingStandby = null;
            log.info("peer manager start");
            bloomFilter = null;
            if (this.connectFailure >= MAX_CONNECT_FAILURE_COUNT) {
                this.connectFailure = 0;
            }
            if (connectedPeers.size() > 0) {
                for (Peer peer : getConnectedPeers()) {
                    peer.connectError();
                    peer.disconnect();
                    abandonPeers.add(peer);
                }
                connectedPeers.clear();
            }
            reconnect();
        } else {
            log.info("peer manager call start, but it is connected already");
        }
    }

    public void stop() {
        if (running.getAndSet(false)) {
            log.info("peer manager stop");
            if (connected.getAndSet(false)) {
                bloomFilter = null;
                sendConnectedChangeBroadcast();
                executor.getQueue().clear();
                executor.submit(new Runnable() {
                    @Override
                    public void run() {
                        for (Peer peer : getConnectedPeers()) {
                            peer.disconnect();
                        }
                    }
                });
            }
        } else {
            log.info("peer manager call stop, but it does not running");
        }
    }

    public void notifyMaxConnectedPeerCountChange() {
        if (running.get()) {
            reconnect();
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

    private void reconnect() {
        if (!running.get()) {
            return;
        }
        executor.submit(new Runnable() {
            @Override
            public void run() {
                restoreHeaders();
                synchronized (connectedPeers) {
                    Iterator<Peer> iterator = connectedPeers.iterator();
                    while (iterator.hasNext()) {
                        if (iterator.next().state == Peer.State.Disconnected) {
                            iterator.remove();
                        }
                    }
                }
                log.info("reconnect {},{}", connectedPeers.size(), getMaxPeerConnect());
                if (connectedPeers.size() >= getMaxPeerConnect()) {
                    return;
                }
                HashSet<Peer> peers = bestPeers();
                for (Peer p : peers) {
                    if (connectedPeers.size() >= getMaxPeerConnect()) {
                        break;
                    }
                    if (connectedPeers.add(p)) {
                        p.connect();
                    }
                }
                sendPeerCountChangeNotification();
                if (connectedPeers.size() == 0) {
                    if (!AbstractApp.bitherjSetting.getDownloadSpvFinish()) {
                        AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
                    }
                    stop();
                }
            }
        });
    }

    public List<Peer> getConnectedPeers() {
        // Iterate a snapshot so peer callbacks never run under the set lock.
        return new CopyOnWriteArrayList<Peer>(connectedPeers);
    }

    private HashSet<Peer> bestPeers() {
        HashSet<Peer> peers = new HashSet<Peer>();
        HashSet<Peer> customPeers = getPeersFromCustomPeer();
        peers.addAll(customPeers);
        if (peers.size() < getMaxPeerConnect()) {
            peers.addAll(AbstractDb.peerProvider.getPeersWithLimit(getMaxPeerConnect() - peers.size()));
        }
        log.info("{} dbpeers", peers.size());
        if (peers.size() < getMaxPeerConnect()) {
            AbstractDb.peerProvider.recreate();
            AbstractDb.peerProvider.addPeers(new ArrayList<Peer>(peers));
            HashSet<Peer> dnsPeers = getPeersFromDns();
            if (dnsPeers.size() > 0) {
                peers.clear();
                peers.addAll(customPeers);
                peers.addAll(AbstractDb.peerProvider.getPeersWithLimit(getMaxPeerConnect() - peers.size()));
            }
        }
        log.info("{} totalpeers", peers.size());
        return peers;
    }

    private HashSet<Peer> getPeersFromDns() {
        HashSet<Peer> peers = new HashSet<Peer>();
        Peer[] ps = DnsDiscovery.instance().getPeers(5, TimeUnit.SECONDS);
        Collections.addAll(peers, ps);
        AbstractDb.peerProvider.addPeers(new ArrayList<Peer>(peers));
        return peers;
    }

    private HashSet<Peer> getPeersFromCustomPeer() {
        HashSet<Peer> peers = new HashSet<Peer>();
        if (Utils.isEmpty(customPeerDnsOrIp)) {
            return peers;
        }
        Peer[] ps = DnsDiscovery.instance().getPeers(customPeerDnsOrIp, customPeerPort, 5, TimeUnit.SECONDS);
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
        peer.connectError();
        peer.disconnect();
        connectedPeers.remove(peer);
        abandonPeers.add(peer);
        reconnect();
    }

    private void addRelayedPeers(final List<Peer> peers) {
        executor.submit(new Runnable() {
            @Override
            public void run() {
                ArrayList<Peer> result = new ArrayList<Peer>();
                for (Peer peer : peers) {
                    if (!abandonPeers.contains(peer)) {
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

            // remove confirmed tx from publish list and relay counts
            for (byte[] hash : txHashes) {
                publishedTx.remove(new Sha256Hash(hash));
                txRelays.remove(new Sha256Hash(hash));
            }
        }
    }

    public void peerConnected(final Peer peer) {
        peerHeadersVerified(peer, null);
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
            if (!connected.getAndSet(true)) {
                sendConnectedChangeBroadcast();
            }
            if (refreshed == null) {
                log.info("Peer {} connected", peer.getPeerAddress().getHostAddress());
                connectFailure = 0;
                bloomFilter = null;
            }
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    if (peer.state != Peer.State.Connected) return;
                    if (refreshed == null) {
                        peer.connectSucceed();
                    } else if (!peer.finishHeaderCheck(refreshed)) {
                        return;
                    }
                    if (peer == refreshingStandby && peer.needsHeaderRefresh) {
                        refreshStandby(bestVerifiedPeer());
                        checkPendingRestore();
                        return;
                    }
                    syncWithVerifiedPeer(peer, refreshed != null);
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
            if (start < 0 || (start > dp.getVersionLastBlockHeight()
                    && !AbstractApp.bitherjSetting.getDownloadSpvFinish())) {
                dp.needsHeaderRefresh = true;
                dp = bestVerifiedPeer();
                continue;
            }
            if (start < localTip.getBlockNo()) {
                syncTarget = null;
                if (!chain.rollbackBlock(start)) return;
                rolledBack = true;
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
        downloadingPeer = dp;
        connected.set(true);

        // every time a new wallet address is added, the bloom filter has to be
        // rebuilt, and each address is only used for
        // one transaction, so here we generate some spare addresses to avoid
        // rebuilding the filter each time a wallet
        // transaction is encountered during the blockchain download (generates twice
        // the external gap limit for both
        // address chains)

        bloomFilter = null; // make sure the bloom filter is updated with any newly
        // generated addresses
        dp.sendFilterLoadMessage(bloomFilterForPeer(dp));

        if (getLastBlockHeight() < dp.getVersionLastBlockHeight()) {

            lastRelayTime = System.currentTimeMillis();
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

    private void syncStopped() {
        synchronizing = false;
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
                if (reason == null || reason == Peer.DisconnectReason.Normal) {
                    peer.connectFail();
                } else if (reason == Peer.DisconnectReason.Timeout) {
                    if (peer.getPeerConnectedCnt() > MAX_CONNECT_FAILURE_COUNT) {
                        // Failed too many times, we don't want to play with it any more.
                        abandonPeer(peer);
                    } else {
                        peer.connectFail();
                    }
                } else {
                    peer.connectError();
                    connectFailure++;
                }
                int previousConnectedCount = connectedPeers.size();
                connectedPeers.remove(peer);
                boolean wasDownloading = downloadingPeer == peer;
                boolean retryRefresh = refreshingStandby == peer;
                boolean reselect = syncTarget == peer || wasDownloading || retryRefresh;
                if (reselect) syncTarget = null;
                log.info("Peer disconnected {} , remaining {} peers , reason: " + reason, peer
                        .getPeerAddress().getHostAddress(), connectedPeers.size());
                if (previousConnectedCount > 0 && connectedPeers.size() == 0) {
                    connected.set(false);
                    sendConnectedChangeBroadcast();
                }

                sendPeerCountChangeNotification();

                for (Sha256Hash txHash : txRelays.keySet()) {
                    txRelays.get(txHash).remove(peer);
                }

                if (wasDownloading) {
                    connected.set(false);
                    downloadingPeer.setSynchronising(false);
                    downloadingPeer = null;
                    syncStopped();
                    if (connectFailure > MaxConnectFailure) {
                        connectFailure = MaxConnectFailure;
                    }
                }

                if (reselect && isRunning()) {
                    Peer alternate = bestVerifiedPeer();
                    if (alternate != null) connected.set(true);
                    if (retryRefresh || (wasDownloading && alternate != null
                            && peer.getVersionLastBlockHeight() > getLastBlockHeight()
                            && alternate.getVersionLastBlockHeight() < peer.getVersionLastBlockHeight())) {
                        refreshStandby(alternate);
                    } else if (alternate != null) {
                        syncWithVerifiedPeer(alternate, false);
                    }
                }
                checkPendingRestore();
                if (!connected.get() && connectFailure == MaxConnectFailure) {
                    if (connectedPeers.isEmpty() && !AbstractApp.bitherjSetting.getDownloadSpvFinish()) {
                        AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
                        stop();
                    }
                    log.info("connect failed {} times, we give up", connectFailure);
                } else if (connectFailure < MaxConnectFailure) {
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
        addRelayedPeers(peers);
    }

    public void relayedTransaction(final Peer fromPeer, final Tx tx, final boolean isConfirmed) {
        relayedTransaction(fromPeer, tx, isConfirmed, null);
    }

    void relayedTransaction(final Peer fromPeer, final Tx tx, final boolean isConfirmed, final Block filteredBlock) {
        if (!isRunning()) {
            return;
        }
        if (fromPeer == downloadingPeer) {
            lastRelayTime = System.currentTimeMillis();
        }
        executor.submit(new Runnable() {
            @Override
            public void run() {
                if (filteredBlock != null) {
                    Block parent = BlockChain.getInstance().getBlock(filteredBlock.getBlockPrev());
                    if (parent == null && AbstractDb.blockProvider.getMainChainBlock(filteredBlock.getBlockHash()) == null) return;
                    if (!verifyRelayedBlocks(Collections.singletonList(filteredBlock), fromPeer)) return;
                    if (parent != null) filteredBlock.verifyDifficultyFromPreviousBlock(parent);
                }
                boolean isRel = AddressManager.getInstance().registerTx(tx, Tx.TxNotificationType
                        .txReceive, isConfirmed);
                if (isRel) {
                    boolean isAlreadyInDb = AbstractDb.txProvider.isExist(tx.getTxHash());

                    if (publishedTx.get(new Sha256Hash(tx.getTxHash())) == null) {
                        publishedTx.put(new Sha256Hash(tx.getTxHash()), tx);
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
                        bloomFilter = null; // reset the filter so a new one will be created with
                        // the new
                        // wallet addresses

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

    private void requestChainFrom(Peer peer) {
        List<byte[]> locators = BlockChain.getInstance().getBlockLocatorArray();
        if (doneSyncFromSPV()) {
            peer.sendGetBlocksMessage(locators, null);
        } else {
            peer.sendGetHeadersMessage(locators, null);
        }
    }

    private void requestMoreFilteredBlocks(Peer peer, Block lastReceived) {
        if (doneSyncFromSPV() && (downloadingPeer == null || downloadingPeer == peer)) {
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
            if (work > 0 || (work == 0 && (candidate == downloadingPeer
                    || (best != downloadingPeer && candidate.pingTime < best.pingTime)))) {
                best = candidate;
            }
        }
        return best;
    }

    // A connected peer can legitimately switch tips. Verify its new proof before changing wallet history.
    private boolean verifyRelayedBlocks(List<Block> blocks, Peer peer) {
        if (peer.state != Peer.State.Connected || peer.checkingHeaders()) return false;
        if (peer.needsHeaderRefresh) {
            blocks.get(0).verifyHeader();
            peer.requestHeaderCheck();
            return false;
        }
        Peer best = bestVerifiedPeer();
        if (best == null) return false;
        BlockChain chain = BlockChain.getInstance();
        Block localTip = chain.getLastBlock();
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
                        if (localTip != null && localTip.getBlockNo() >= MainnetHeaders.CHECKPOINT_HEIGHT) {
                            block.verifyHeader();
                            peer.requestHeaderCheck();
                        } else {
                            requestChainFrom(peer);
                        }
                        return false;
                    }
                    height = stored.getBlockNo() - 1;
                }
            }
            MainnetHeaders proof = peer.verifiedHeaders();
            if (!proof.matches(block.getBlockPrev(), height) || !proof.matches(block.getBlockHash(), height + 1)) {
                block.verifyHeader();
                peer.requestHeaderCheck();
                return false;
            }
            MainnetHeaders bestProof = best.verifiedHeaders();
            if (best != peer && (!bestProof.matches(block.getBlockPrev(), height)
                    || !bestProof.matches(block.getBlockHash(), height + 1))) {
                if (height + 1 > proof.tip().getBlockNo()) peer.requestHeaderCheck();
                return false;
            }
            if (localTip != null && height + 1 >= MainnetHeaders.CHECKPOINT_HEIGHT && height < localTip.getBlockNo()
                    && AbstractDb.blockProvider.getMainChainBlock(block.getBlockHash()) == null) {
                if (height + 1 > proof.tip().getBlockNo()) peer.requestHeaderCheck();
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
        executor.submit(new Runnable() {
            @Override
            public void run() {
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
                    if (doneSyncFromSPV()) {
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
                        for (Block block : blocks) fromPeer.recordAcceptedHeader(block);
                        rememberHeaders(fromPeer);
                        reconsiderSyncTarget(fromPeer);
                        if (getLastBlockHeight() < fromPeer.getVersionLastBlockHeight()) {
                            fromPeer.sendGetHeadersMessage(Arrays.asList(blocks.get(blocks.size() - 1).getBlockHash(),
                                    blocks.get(0).getBlockHash()), null);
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

        executor.submit(new Runnable() {
            @Override
            public void run() {
                Block oldLastBlock = BlockChain.getInstance().lastBlock;
                try {
                    if (!verifyRelayedBlocks(Collections.singletonList(block), fromPeer)) {
                        fromPeer.deferBlockRequest(block);
                        return;
                    }
                    if (BlockChain.getInstance().relayedBlock(block)) {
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
        executor.submit(new Runnable() {
            @Override
            public void run() {
                // todo:
                // track the observed bloom filter false positive rate using a low pass filter to
                // smooth out variance

                try {
                    if (!verifyRelayedBlocks(blockList, fromPeer)) {
                        for (Block block : blockList) fromPeer.deferBlockRequest(block);
                        return;
                    }
                    int relayedCnt = BlockChain.getInstance().relayedBlocks(blockList);
                    if (relayedCnt > 0) {
                        for (Block block : blockList) {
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
        final Tx tx = publishedTx.get(new Sha256Hash(txHash));
        if (tx != null) {
            bloomFilter = null;
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    if (txRelays.get(new Sha256Hash(txHash)) == null) {
                        txRelays.put(new Sha256Hash(txHash), new HashSet<Peer>());
                    }
                    long count = txRelays.get(new Sha256Hash(txHash)).size();
                    txRelays.get(new Sha256Hash(txHash)).add(byPeer);
                    if (txRelays.get(new Sha256Hash(txHash)).size() > count) {
                        tx.sawByPeer();
                    }
                }
            });
        }
        return tx;
    }

    public BloomFilter bloomFilterForPeer(Peer peer) {
        if (!isRunning()) {
            return null;
        }
        BloomFilter filter = getBloomFilter();
        filterFpRate = filter.getFalsePositiveRate(bloomFilterElementCount);
        filterUpdateHeight = getLastBlockHeight();
        return filter;
    }

    public void publishTransaction(final Tx tx) throws PublishUnsignedTxException {
        if (!tx.isSigned()) {
            throw new PublishUnsignedTxException();
        }

        AddressManager.getInstance().registerTx(tx, Tx.TxNotificationType.txSend, false);

        publishedTx.put(new Sha256Hash(tx.getTxHash()), tx);

        executor.submit(new Runnable() {
            @Override
            public void run() {
//                bloomFilter = null;
//                for (Peer p : connectedPeers) {
//                    p.sendFilterLoadMessage(getBloomFilter());
//                }
                if (connectedPeers.size() > 0) {
                    Iterator<Peer> iterator = getConnectedPeers().iterator();
                    Sha256Hash hash = new Sha256Hash(tx.getTxHash());
                    if (iterator.hasNext()) {
                        iterator.next();
                    }
                    while (iterator.hasNext()) {
                        iterator.next().sendInvMessageWithTxHash(hash);
                    }
                }
                schedulePublishTxTimeoutTimer(BitherjSettings.PROTOCOL_TIMEOUT, tx.getTxHash());
            }
        });
    }

    public void requestBloomFilterRecalculate() {
        bloomFilter = null;
    }

    private BloomFilter getBloomFilter() {
        if (bloomFilter == null) {

            filterUpdateHeight = getLastBlockHeight();
            filterFpRate = BloomFilter.DEFAULT_BLOOM_FILTER_FP_RATE;

            if (downloadingPeer != null && filterUpdateHeight + 500 < downloadingPeer.getVersionLastBlockHeight()) {
                filterFpRate = BloomFilter.BLOOM_REDUCED_FALSEPOSITIVE_RATE; // lower false
                // positive rate during chain sync
            } else if (downloadingPeer != null && filterUpdateHeight < downloadingPeer
                    .getVersionLastBlockHeight()) { // partially
                // lower fp rate if we're nearly synced
                filterFpRate -= (BloomFilter.DEFAULT_BLOOM_FILTER_FP_RATE - BloomFilter
                        .BLOOM_REDUCED_FALSEPOSITIVE_RATE) * (downloadingPeer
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
            bloomFilterElementCount = addresses.size() * 2 + outs.size() + (AddressManager
                    .getInstance().hasHDAccountHot() ? AddressManager.getInstance().getHDAccountHot()
                    .elementCountForBloomFilter() : 0) + (AddressManager.getInstance()
                    .hasHDAccountMonitored() ? AddressManager.getInstance().getHDAccountMonitored
                    ().elementCountForBloomFilter() : 0) + desktopHDMElementCount + 100;

            BloomFilter filter = new BloomFilter(bloomFilterElementCount, filterFpRate, tweak,
                    BloomFilter.BloomUpdate.UPDATE_ALL);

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

    public long getVerifiedSyncHeight() {
        Peer target = syncTarget;
        if (!isRunning() || refreshingStandby != null || target == null || target.state != Peer.State.Connected
                || target.checkingHeaders() || target.needsHeaderRefresh) return -1;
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
        private boolean isWaiting = false;

        public PeerManagerExecutorService() {
            super(1, 1, 0L, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<Runnable>());
        }

        @Override
        public void execute(Runnable command) {
            int waiting = getQueue().size();
            if (getQueue().size() >= TaskCapacity) {
                isWaiting = true;
                try {
                    log.info("PeerManagerExecutor full capacity with " + waiting + " waiting");
                    executeLock.lockInterruptibly();
                    fullCondition.await();
                    log.info("PeerManagerExecutor execute again with " + getQueue().size() + " " +
                            "waiting");
                } catch (InterruptedException e) {
                    e.printStackTrace();
                } finally {
                    executeLock.unlock();
                }
            }
            super.execute(command);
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
                try {
                    executeLock.lock();
                    fullCondition.signal();
                } finally {
                    executeLock.unlock();
                }
                isWaiting = false;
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
        long now = System.currentTimeMillis();
        if (downloadingPeer != null && downloadingPeer.checkingHeaders()) {
            // The header request has its own socket timeout.
            scheduleTimeoutTimer(BitherjSettings.PROTOCOL_TIMEOUT);
            return;
        }
        if (now - lastRelayTime < BitherjSettings.PROTOCOL_TIMEOUT) { // the download peer
            // relayed something in time, so restart timer
            scheduleTimeoutTimer(BitherjSettings.PROTOCOL_TIMEOUT - (now - lastRelayTime));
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

    private void scheduleTimeoutTimer(long delay) {
        cancelTimeoutTimer();
        syncTimeOutTimer = new Timer();
        syncTimeOutTimer.schedule(new TimerTask() {
            @Override
            public void run() {
                syncTimeout();
            }
        }, delay);
    }


    private void publishTxTimeout(final byte[] txHash) {
        executor.execute(new Runnable() {
            @Override
            public void run() {
                cancelPublishTxTimeoutTimer(txHash);
                for (Peer peer : getConnectedPeers()) {
                    peer.disconnect();
                }
            }
        });
    }

    private void cancelPublishTxTimeoutTimer(byte[] txHash) {
        Sha256Hash hash = new Sha256Hash(txHash);
        if (publishTxTimeoutTimers != null && publishTxTimeoutTimers.containsKey(hash)) {
            Timer publishTxTimeoutTimer = publishTxTimeoutTimers.get(hash);
            publishTxTimeoutTimers.remove(hash);
            publishTxTimeoutTimer.cancel();
            publishTxTimeoutTimer = null;
        }
    }

    private void schedulePublishTxTimeoutTimer(long delay, final byte[] txHash) {
        cancelPublishTxTimeoutTimer(txHash);
        if (publishTxTimeoutTimers == null) {
            publishTxTimeoutTimers = new HashMap<Sha256Hash, Timer>();
        }

        Timer publishTxTimeoutTimer = new Timer();
        publishTxTimeoutTimers.put(new Sha256Hash(txHash), publishTxTimeoutTimer);
        publishTxTimeoutTimer.schedule(new TimerTask() {
            @Override
            public void run() {
                publishTxTimeout(txHash);
            }
        }, delay);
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
        instance = null;
        NioClientManager.instance().onDestroy();
    }
}
