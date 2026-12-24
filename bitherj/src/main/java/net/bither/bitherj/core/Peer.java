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

import com.google.common.util.concurrent.Service;
import com.google.common.util.concurrent.SettableFuture;

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.exception.ScriptException;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.message.AlertMessage;
import net.bither.bitherj.message.BlockMessage;
import net.bither.bitherj.message.FeeFilterMessage;
import net.bither.bitherj.message.FilterAddMessage;
import net.bither.bitherj.message.FilteredBlockMessage;
import net.bither.bitherj.message.GetAddrMessage;
import net.bither.bitherj.message.GetBlocksMessage;
import net.bither.bitherj.message.GetDataMessage;
import net.bither.bitherj.message.GetHeadersMessage;
import net.bither.bitherj.message.HeadersMessage;
import net.bither.bitherj.message.InventoryMessage;
import net.bither.bitherj.message.MemoryPoolMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.NotFoundMessage;
import net.bither.bitherj.message.PingMessage;
import net.bither.bitherj.message.PongMessage;
import net.bither.bitherj.message.RejectMessage;
import net.bither.bitherj.message.VersionAck;
import net.bither.bitherj.message.VersionMessage;
import net.bither.bitherj.net.NioClientManager;
import net.bither.bitherj.net.PeerSocketHandler;
import net.bither.bitherj.script.Script;
import net.bither.bitherj.utils.InventoryItem;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.Utils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public class Peer extends PeerSocketHandler {
    private static final int MAX_GETDATA_HASHES = 50000;

    private static final int MAX_UNRELATED_TX_RELAY_COUNT = 1000;

    private static final int BLOOMFILTER_UPDATE_BLOCK_INTERVAL = 100;

    private static final int GET_BLOCK_DATA_PIECE_SIZE = 1;

    private static final int MAX_PEER_MANAGER_WAITING_TASK_COUNT = 1;

    private static final int RELAY_BLOCK_COUNT_WHEN_SYNC = 1;

    private static final int PEER_MANAGER_MAX_TASK_CHECKING_INTERVAL = 100;

    private static final Logger log = LoggerFactory.getLogger(Peer.class);
    private static final int TimeOutDelay = 7000;
    // Bound slow progress independently of the height advertised by the peer.
    private static final long HEADER_CHECK_WINDOW_MILLIS = TimeUnit.MINUTES.toMillis(5);

    public enum State {
        Disconnected, Connecting, Connected
    }

    enum DisconnectReason {
        Normal, NoneProtocol, Timeout, LocalStorage
    }

    private volatile DisconnectReason closeReason = DisconnectReason.Normal;
    public volatile State state;

    private MainnetHeaders verifiedHeaders;
    volatile MainnetHeaders initialCheck;
    volatile int suggestedHeight;
    volatile boolean rejectedReplay;
    private MainnetHeaders probeBase;
    private List<byte[]> probeLocators;
    private boolean retriedEmptyProbe;
    private boolean restartedHeaderCheck;
    private int highestCheckedHeight, headerWindowHeight;
    private long headerWindowStartNanos, headerProgressNanos;
    private int relayChecksSinceProgress;
    private volatile MainnetHeaders pendingHeaders;
    private volatile boolean headersSubmitted;
    volatile boolean needsHeaderRefresh;

    protected InetAddress peerAddress;
    protected int peerTimestamp;
    protected int peerPort;
    protected long peerServices;
    protected int peerConnectedCnt;
    protected volatile long versionLastBlockHeight;
    protected int version;
    protected long nonce;
    protected String userAgent;

    public long pingTime;
    private long pingStartTime;
    private int timestamp;
    private int filterBlockCount;

    private boolean sentVerAck, gotVerAck;

    private final HashSet<Sha256Hash> currentTxHashes, knownTxHashes;
    private enum BlockRequest { Pending, DeferredWithoutMatches, DeferredWithMatches }
    private final HashMap<Sha256Hash, BlockRequest> requestedBlocks = new HashMap<Sha256Hash, BlockRequest>();
    private final LinkedHashSet<Sha256Hash> currentBlockHashes;
    private final HashMap<Sha256Hash, HashSet<Tx>> needToRequestDependencyDict;
    private final ArrayList<Sha256Hash> invBlockHashes;
    private Block currentFilteredBlock;
    private byte[] witnessBlockHash;
    private SettableFuture<BlockMessage> witnessBlock;
    private VersionMessage versionMessage;
    private volatile boolean bloomFilterSent;
    // Each in-flight block filter needs its own additions, even when both lists are empty.
    private final Set<List<Sha256Hash>> filterReloads =
            Collections.newSetFromMap(new IdentityHashMap<List<Sha256Hash>, Boolean>(1));
    private volatile long feeFilter = -1;
    private volatile boolean relayProbe;
    private boolean customPeer;

    private int unrelatedTxRelayCount;
    private volatile boolean synchronising;
    private int syncStartBlockNo;
    private long syncStartPeerBlockNo;
    private int synchronisingBlockCount;

    private List<Block> syncBlocks; // todo: this cache is no use
    private List<Sha256Hash> syncBlockHashes;


    public Peer(InetAddress address) {
        this(address, BitherjSettings.port);
    }

    public Peer(InetAddress address, int port) {
        super(new InetSocketAddress(address, port));
        this.peerAddress = address;
        peerPort = port;
        state = State.Disconnected;
        peerServices = 1;
        currentTxHashes = new HashSet<Sha256Hash>();
        currentBlockHashes = new LinkedHashSet<Sha256Hash>();
        knownTxHashes = new HashSet<Sha256Hash>();
        needToRequestDependencyDict = new HashMap<Sha256Hash, HashSet<Tx>>();
        invBlockHashes = new ArrayList<Sha256Hash>();
        unrelatedTxRelayCount = 0;
        nonce = new Random().nextLong();
        peerTimestamp = (int) (new Date().getTime() / 1000 - 24 * 60 * 60 * (3 + new Random()
                .nextFloat() * 4));
        synchronising = false;
        syncBlocks = new ArrayList<Block>();
        syncBlockHashes = new ArrayList<Sha256Hash>();
    }

    public void connect() {
        if (state != State.Disconnected) {
            log.info("peer[{}:{}] call connect, but its state is not disconnected",
                    this.peerAddress.getHostAddress(), this.peerPort);
            return;
        } else {
            log.info("peer[{}:{}] call connect", this.peerAddress.getHostAddress(), this.peerPort);
            closeReason = DisconnectReason.Normal;
            sentVerAck = gotVerAck = false;
            feeFilter = -1;
            verifiedHeaders = null;
            suggestedHeight = 0;
            rejectedReplay = false;
            probeBase = null;
            probeLocators = null;
            relayChecksSinceProgress = 0;
            pendingHeaders = null;
            headersSubmitted = false;
            versionLastBlockHeight = 0;
            state = State.Connecting;
            if (!NioClientManager.instance().isRunning()) {
                if (NioClientManager.instance().startAndWait() != Service.State.RUNNING) {
                    NioClientManager.instance().startUpError();
                }
            }
            setTimeoutEnabled(true);
            setSocketTimeout(TimeOutDelay);
            bloomFilterSent = false;
            synchronized (knownTxHashes) {
                knownTxHashes.clear();
            }
            try {
                NioClientManager.instance().openConnection(new InetSocketAddress(getPeerAddress(),
                        peerPort), this);
            } catch (Exception ex) {
                exceptionCaught(ex);
            }
        }
    }

    void disconnectForStorageFailure() {
        if (state == State.Disconnected) return;
        closeReason = DisconnectReason.LocalStorage;
        disconnect();
    }

    public void disconnect() {
        if (state == State.Disconnected) {
            return;
        } else {
            log.info("peer[{}:{}] call disconnect", this.peerAddress.getHostAddress(), this
                    .peerPort);
            state = State.Disconnected;
            cancelWitnessBlock();
            close();
        }
    }

    @Override
    protected void processMessage(Message m) throws Exception {
        if (m == null || state == State.Disconnected) {
            return;
        }
        // Core may send feefilter while the initial header proof is still pending.
        if (m instanceof FeeFilterMessage) {
            if (!sentVerAck || version < FeeFilterMessage.MIN_PROTOCOL_VERSION) return;
            boolean wasHigh = highFeeFilter();
            feeFilter = ((FeeFilterMessage) m).getFeeRate();
            if (relayProbe) {
                if (gotVerAck) checkRelayProbe();
            } else if (state == State.Connected && !wasHigh && highFeeFilter()) {
                PeerManager.instance().checkMempoolPeers();
            }
            return;
        }
        if (m instanceof HeadersMessage && pendingHeaders != null) {
            if (!headersSubmitted) {
                acceptMainnetHeaders(((HeadersMessage) m).getBlockHeaders());
            }
            return;
        }
        if ((state == State.Connecting || relayProbe) && !(m instanceof VersionMessage) &&
                !(m instanceof VersionAck) && !(m instanceof PingMessage)) {
            return;
        }
        if (m instanceof BlockMessage) {
            processBlock((BlockMessage) m);
            return;
        }
        if (currentFilteredBlock != null && !(m instanceof Tx)) {
            currentFilteredBlock = null;
            currentTxHashes.clear();
            exceptionCaught(new ProtocolException("Expect more tx for current filtering block, but got a " + m.getClass().getSimpleName() + " message"));
        }

        if (m instanceof NotFoundMessage) {
            // This is sent to us when we did a getdata on some transactions that aren't in the
            // peers memory pool.
            // Because NotFoundMessage is a subclass of InventoryMessage,
            // the test for it must come before the next.
            processNotFoundMessage((NotFoundMessage) m);
        } else if (m instanceof InventoryMessage) {
            processInv((InventoryMessage) m);
        } else if (m instanceof FilteredBlockMessage) {
            startFilteredBlock((FilteredBlockMessage) m);
        } else if (m instanceof Tx) {
            processTransaction((Tx) m);
        } else if (m instanceof GetDataMessage) {
            processGetData((GetDataMessage) m);
        } else if (m instanceof HeadersMessage) {
            processHeaders((HeadersMessage) m);
        } else if (m instanceof AlertMessage) {
            processAlert((AlertMessage) m);
        } else if (m instanceof VersionMessage) {
            processVersionMessage((VersionMessage) m);
        } else if (m instanceof VersionAck) {
            if (!sentVerAck) {
                throw new ProtocolException("got a version ack before version");
            } else if (gotVerAck) {
                throw new ProtocolException("got more than one version ack");
            }
            gotVerAck = true;
            if (relayProbe) {
                checkRelayProbe();
            } else {
                requestHeaderCheck();
            }
        } else if (m instanceof PingMessage) {
            if (((PingMessage) m).hasNonce()) {
                sendMessage(new PongMessage(((PingMessage) m).getNonce()));
            }
        } else if (m instanceof PongMessage) {
            processPong((PongMessage) m);
        } else if (m instanceof RejectMessage) {
            processReject((RejectMessage) m);
        }
    }

    void setRelayProbe(boolean probe) {
        relayProbe = probe;
    }

    boolean isRelayProbe() {
        return relayProbe;
    }

    void setCustomPeer() {
        customPeer = true;
    }

    // A peer's incoming fee preference is a hint only. Never filter wallet transactions by it.
    boolean highFeeFilter() {
        return feeFilter >= 1000;
    }

    boolean lowFeeFilter() {
        return feeFilter >= 0 && feeFilter < 1000;
    }

    private void checkRelayProbe() {
        if (highFeeFilter()) {
            disconnect();
        } else if (lowFeeFilter()) {
            if (state == State.Connecting && !checkingHeaders()) requestHeaderCheck();
        } else {
            // Enable relay without disclosing any wallet data while waiting for BIP133.
            sendMessage(new BloomFilter(1, 0.001, 0, BloomFilter.BloomUpdate.UPDATE_NONE));
        }
    }

    synchronized boolean idleForReplacement() {
        return state == State.Connected && !synchronising && !checkingHeaders() &&
                !needsHeaderRefresh && requestedBlocks.isEmpty() && witnessBlock == null;
    }

    private void processNotFoundMessage(NotFoundMessage m) {
        // This is received when we previously did a getdata but the peer couldn't find what we
        // requested in it's
        // memory pool. Typically, because we are downloading dependencies of a relevant
        // transaction and reached
        // the bottom of the dependency tree (where the unconfirmed transactions connect to
        // transactions that are
        // in the chain).
        //
        // We go through and cancel the pending getdata futures for the items we were told
        // weren't found.
        log.info("peer[{}:{}] receive {} notfound item ", this.peerAddress.getHostAddress(),
                this.peerPort, m.getItems().size());
        for (InventoryItem item : m.getItems()) {
            if (item.type == InventoryItem.Type.WitnessBlock) {
                synchronized (this) {
                    if (Arrays.equals(witnessBlockHash, item.hash)) cancelWitnessBlock();
                }
                continue;
            }
            if ((item.type == InventoryItem.Type.Transaction || item.type == InventoryItem.Type.WitnessTransaction)
                    && item.hash != null && item.hash.length > 0) {
                Sha256Hash hash = new Sha256Hash(item.hash);
                synchronized (knownTxHashes) {
                    knownTxHashes.remove(hash);
                }
                checkDependencyWithNotFoundMsg(hash);
            } else if ((item.type == InventoryItem.Type.Block || item.type == InventoryItem.Type.FilteredBlock
                    || item.type == InventoryItem.Type.WitnessFilteredBlock) && finishedBlockRequest(new Sha256Hash(item.hash))) {
                currentBlockHashes.remove(new Sha256Hash(item.hash));
                if (currentBlockHashes.isEmpty() && !invBlockHashes.isEmpty()) sendGetBlocksDataNextPiece();
            }
        }
    }

    private void checkDependencyWithNotFoundMsg(Sha256Hash hash) {
        HashSet<Tx> needCheckDependencyTxs = needToRequestDependencyDict.get(hash);
        if (needCheckDependencyTxs == null) {
            return;
        } else {
            needToRequestDependencyDict.remove(hash);
        }
        HashSet<Tx> checkedTxs = new HashSet<Tx>();

        for (Tx eachTx : needCheckDependencyTxs) {
            boolean stillNeedDependency = false;
            for (HashSet<Tx> set : needToRequestDependencyDict.values()) {
                if (set.contains(eachTx)) {
                    stillNeedDependency = true;
                    break;
                }
            }
            if (!stillNeedDependency) {
                PeerManager.instance().relayedTransaction(this, eachTx, false);
                checkedTxs.add(eachTx);
            }
        }
        for (Tx eachTx : checkedTxs) {
            checkDependencyWith(eachTx);
        }
    }

    private void checkDependencyWith(Tx tx) {
        HashSet<Tx> needCheckDependencyTxs = needToRequestDependencyDict.get(new Sha256Hash(tx
                .getTxHash()));
        if (needCheckDependencyTxs == null) {
            return;
        } else {
            needToRequestDependencyDict.remove(new Sha256Hash(tx.getTxHash()));
        }
        HashSet<Tx> invalidTxs = new HashSet<Tx>();
        HashSet<Tx> checkedTxs = new HashSet<Tx>();
        for (Tx eachTx : needCheckDependencyTxs) {
            boolean valid = true;
            for (int i = 0;
                 i < eachTx.getIns().size();
                 i++) {
                if (Arrays.equals(eachTx.getIns().get(i).getTxHash(), tx.getTxHash())) {
                    valid = false;
                    for (Out out : tx.getOuts()) {
                        if (out.getOutSn() == eachTx.getIns().get(i).getInSn()) {
                            byte[] outScript = out
                                    .getOutScript();
                            Script pubKeyScript = new Script(outScript);
                            Script script = new Script(eachTx.getIns().get(i).getInSignature());
                            try {
                                script.correctlySpends(eachTx, i, pubKeyScript, true);
                                valid &= true;
                            } catch (ScriptException e) {
                                valid &= false;
                            }
                        }
                    }

                    if (!valid) {
                        break;
                    }
                }
            }
            if (valid) {
                boolean stillNeedDependency = false;
                for (HashSet<Tx> set : needToRequestDependencyDict.values()) {
                    if (set.contains(eachTx)) {
                        stillNeedDependency = true;
                        break;
                    }
                }
                if (!stillNeedDependency) {
                    PeerManager.instance().relayedTransaction(this, eachTx, false);
                    checkedTxs.add(eachTx);
                }
            } else {
                invalidTxs.add(eachTx);
            }
        }
        for (Tx eachTx : invalidTxs) {
            log.warn(getPeerAddress().getHostAddress() + "tx:" + Utils.bytesToHexString(eachTx
                    .getTxHash()) + " is invalid");
            clearInvalidTxFromDependencyDict(eachTx);
        }
        for (Tx eachTx : checkedTxs) {
            checkDependencyWith(eachTx);
        }
    }

    private void clearInvalidTxFromDependencyDict(Tx tx) {
        for (HashSet<Tx> set : needToRequestDependencyDict.values()) {
            if (set.contains(tx)) {
                set.remove(tx);
            }
        }
        HashSet<Tx> subTxs = needToRequestDependencyDict.get(new Sha256Hash(tx.getTxHash()));
        if (subTxs != null) {
            needToRequestDependencyDict.remove(new Sha256Hash(tx.getTxHash()));
            for (Tx eachTx : subTxs) {
                clearInvalidTxFromDependencyDict(eachTx);
            }
        }
    }

    private void processInv(InventoryMessage inv) {
        List<InventoryItem> items = inv.getItems();

        if (items == null || items.size() == 0) {
            return;
        } else if (items.size() > MAX_GETDATA_HASHES) {
            log.info(this.getPeerAddress().getHostAddress() + " dropping inv message, " +
                    "" + items.size() + " is too many items, max is " + MAX_GETDATA_HASHES);
            return;
        }
        if (!bloomFilterSent) {
            log.info("Peer {} received inv. But we didn't send bloomfilter. Ignore");
            return;
        }
        ArrayList<Sha256Hash> txHashSha256Hashs = new ArrayList<Sha256Hash>();
        ArrayList<Sha256Hash> blockHashSha256Hashs = new ArrayList<Sha256Hash>();
        for (InventoryItem item : items) {
            InventoryItem.Type type = item.type;
            byte[] hash = item.hash;
            if (hash == null || hash.length == 0) {
                continue;
            }
            switch (type) {
                case Transaction:
                case WitnessTransaction:
                    Sha256Hash big = new Sha256Hash(hash);
                    if (!txHashSha256Hashs.contains(big)) {
                        txHashSha256Hashs.add(big);
                    }
                    break;
                case Block:
                case FilteredBlock:
                case WitnessFilteredBlock:
//                    if(PeerManager.instance().getDownloadingPeer() == null || getDownloadData()) {
                    Sha256Hash bigBlock = new Sha256Hash(hash);
                    if (!blockHashSha256Hashs.contains(bigBlock)) {
                        blockHashSha256Hashs.add(bigBlock);
                    }
//                    }
                    break;
            }
        }

        blockHashSha256Hashs.removeAll(invBlockHashes);

        log.info(getPeerAddress().getHostAddress() + " got inv with " + items.size() + " items "
                + txHashSha256Hashs.size() + " tx " + blockHashSha256Hashs.size() + " block");

        if (txHashSha256Hashs.size() > 10000) {
            return;
        }

        invBlockHashes.addAll(blockHashSha256Hashs);

        synchronized (knownTxHashes) {
            txHashSha256Hashs.removeAll(knownTxHashes);
            knownTxHashes.addAll(txHashSha256Hashs);
        }

        sendGetBlocksDataNextPiece(txHashSha256Hashs);

        if (blockHashSha256Hashs.size() == 1 && canRequestBlocks()) {
            ping();
        }

        if (blockHashSha256Hashs.size() > 0) {
            this.increaseBlockNo(blockHashSha256Hashs.size());
        }
    }

    private void sendGetBlocksDataNextPiece() {
        sendGetBlocksDataNextPiece(new ArrayList<Sha256Hash>());
    }

    boolean canRequestBlocks() {
        Peer downloadingPeer = PeerManager.instance().getDownloadingPeer();
        return downloadingPeer == null || equals(downloadingPeer);
    }

    private void sendGetBlocksDataNextPiece(List<Sha256Hash> withTxHashes) {
        if (!canRequestBlocks()) {
            // A promoted peer receives a fresh block inventory from the wallet's current tip.
            invBlockHashes.clear();
            if (!withTxHashes.isEmpty()) {
                sendGetDataMessageWithTxHashesAndBlockHashes(withTxHashes, null);
            }
            return;
        }
        List<Sha256Hash> blockHashesPiece = new ArrayList<Sha256Hash>(invBlockHashes.subList(0,
                Math.min(invBlockHashes.size(), GET_BLOCK_DATA_PIECE_SIZE)));
        invBlockHashes.removeAll(blockHashesPiece);
        sendGetDataMessageWithTxHashesAndBlockHashes(withTxHashes, blockHashesPiece);

        if (blockHashesPiece.size() > 0) {
            //remember blockHashes in case we need to refetch them with an updated bloom filter
            currentBlockHashes.addAll(blockHashesPiece);
            if (currentBlockHashes.size() > MAX_GETDATA_HASHES) {
                Iterator iterator = currentBlockHashes.iterator();
                while (iterator.hasNext() && currentBlockHashes.size() > MAX_GETDATA_HASHES / 2) {
                    iterator.remove();
                }
            }
            if (this.synchronising) {
                this.syncBlockHashes.addAll(blockHashesPiece);
            }
        }
    }

    private void increaseBlockNo(int blockCount) {
        if (this.synchronising) {
            synchronisingBlockCount += blockCount;
        }
    }

    // Called only on the address lookup worker. This request never participates in SPV sync.
    BlockMessage requestWitnessBlock(byte[] hash) throws InterruptedException, ExecutionException, TimeoutException {
        SettableFuture<BlockMessage> result = SettableFuture.create();
        synchronized (this) {
            if (state != State.Connected || versionMessage == null || !versionMessage.isWitnessSupported()
                    || checkingHeaders() || needsHeaderRefresh || synchronising || witnessBlock != null) return null;
            witnessBlockHash = hash.clone();
            witnessBlock = result;
        }
        try {
            GetDataMessage request = new GetDataMessage();
            request.addBlock(hash, true);
            sendMessage(request);
            return result.get(BitherjSettings.PROTOCOL_TIMEOUT, TimeUnit.MILLISECONDS);
        } finally {
            synchronized (this) {
                witnessBlockHash = null;
                witnessBlock = null;
            }
        }
    }

    private synchronized void processBlock(BlockMessage message) {
        if (witnessBlock != null && Arrays.equals(witnessBlockHash, message.getBlockHash())) {
            witnessBlock.set(message);
        }
    }

    private synchronized void cancelWitnessBlock() {
        if (witnessBlock != null) witnessBlock.cancel(false);
    }

    private void startFilteredBlock(FilteredBlockMessage m) {
        Block block = m.getBlock();
        block.verifyHeader();

        log.info("peer[{}:{}] receive filtered block {} with {} tx",
                this.peerAddress.getHostAddress(), this.peerPort,
                Utils.hashToString(block.getBlockHash()), block.getTxHashes().size());

        currentBlockHashes.remove(new Sha256Hash(block.getBlockHash()));
        ArrayList<Sha256Hash> txHashes = new ArrayList<Sha256Hash>();
        for (byte[] txHash : block.getTxHashes()) {
            txHashes.add(new Sha256Hash(txHash));
            log.info("peer[{}:{}] receive filtered block {} tx {}",
                    this.peerAddress.getHostAddress(), this.peerPort,
                    Utils.hashToString(m.getBlock().getBlockHash()), Utils.hashToString(txHash));
        }
//        txHashes.removeAll(knownTxHashes);

        // wait util we get all the tx messages before processing the block
        if (txHashes.size() > 0) {
            currentFilteredBlock = block;
            currentTxHashes.clear();
            currentTxHashes.addAll(txHashes);
        } else {
            relayFilteredBlock(block);
        }
        if (currentBlockHashes.isEmpty() && !invBlockHashes.isEmpty()) {
            boolean waitingLoged = false;
            while (PeerManager.instance().waitingTaskCount() >
                    MAX_PEER_MANAGER_WAITING_TASK_COUNT) {
                try {
                    if (!waitingLoged) {
                        if (BitherjSettings.LOG_DEBUG) {
                            log.info("Peer {} waiting for PeerManager task count {}", peerAddress
                                    .getHostAddress(), PeerManager.instance().waitingTaskCount());
                        }
                        waitingLoged = true;
                    }
                    Thread.sleep(PEER_MANAGER_MAX_TASK_CHECKING_INTERVAL);
                } catch (InterruptedException e) {
                }
            }

            sendGetBlocksDataNextPiece();
        }
    }

    private void relayFilteredBlock(Block block) {
        boolean requestMore = currentBlockHashes.isEmpty() && invBlockHashes.isEmpty();
        if (synchronising && syncBlockHashes.remove(new Sha256Hash(block.getBlockHash()))) {
            syncBlocks.add(block);
            if (syncBlockHashes.isEmpty() || syncBlocks.size() >= RELAY_BLOCK_COUNT_WHEN_SYNC) {
                PeerManager.instance().relayedBlocks(this, syncBlocks, requestMore);
                syncBlocks.clear();
            }
        } else {
            PeerManager.instance().relayedBlock(this, block, requestMore);
        }
    }

    private void processTransaction(Tx tx) throws VerificationException {
        if (currentFilteredBlock != null && currentTxHashes.contains(new Sha256Hash(tx.getTxHash()))) {
            PeerManager.instance().relayedTransaction(this, tx, true, currentFilteredBlock);
            // we can't we byte array hash or BigInteger as the key.
            // byte array can't be compared
            // BigInteger can't be cast back to byte array
            // so we use Sha256Hash class here as key

            boolean removed = currentTxHashes.remove(new Sha256Hash(tx.getTxHash()));
            log.info("peer[{}:{}] receive tx {} filtering block: {}, remaining tx {}, remove {}",
                    this.peerAddress.getHostAddress(), this.peerPort,
                    Utils.hashToString(tx.getTxHash()), Utils.hashToString(currentFilteredBlock
                            .getBlockHash()), currentTxHashes.size(),
                    removed ? "success" : "failed");
            if (currentTxHashes.size() == 0) { // we received the entire block including all
                // matched tx
                Block block = currentFilteredBlock;
                currentFilteredBlock = null;
                currentTxHashes.clear();
                relayFilteredBlock(block);
            }
        } else {
            log.info("peer[{}:{}] receive tx {}", this.peerAddress.getHostAddress(),
                    this.peerPort, Utils.hashToString(tx.getTxHash()));
            if (AddressManager.getInstance().isTxRelated(tx, tx.getInAddresses())) {
                unrelatedTxRelayCount = 0;
            } else {
                unrelatedTxRelayCount++;
                if (unrelatedTxRelayCount > MAX_UNRELATED_TX_RELAY_COUNT) {
                    exceptionCaught(new Exception("Peer " + getPeerAddress().getHostAddress() + " is junking us. Drop it."));
                    return;
                }
                return;
            }


            boolean valid = true;
            try {
                tx.verify();
                valid = true;
            } catch (VerificationException e) {
                valid = false;
            }
            if (valid && !tx.hasDustOut()) {
                PeerManager.instance().relayedTransaction(this, tx, false);
            }
            /*
            log.info("peer[{}:{}] receive tx {}", this.peerAddress.getHostAddress(),
                    this.peerPort, Utils.hashToString(tx.getTxHash()));
            if (needToRequestDependencyDict.get(new Sha256Hash(tx.getTxHash())) == null || needToRequestDependencyDict.get(new Sha256Hash(tx.getTxHash())).size() == 0) {
                if (AddressManager.getInstance().isTxRelated(tx)) {
                    unrelatedTxRelayCount = 0;
                } else {
                    unrelatedTxRelayCount++;
                    if (unrelatedTxRelayCount > MAX_UNRELATED_TX_RELAY_COUNT) {
                        exceptionCaught(new Exception("Peer " + getPeerAddress().getHostAddress() + " is junking us. Drop it."));
                        return;
                    }
                }
            }

            // check dependency
            HashMap<Sha256Hash, Tx> dependency = AbstractDb.txProvider.getTxDependencies(tx);
            HashSet<Sha256Hash> needToRequest = new HashSet<Sha256Hash>();
            boolean valid = true;
            for (int i = 0;
                 i < tx.getIns().size();
                 i++) {
                Tx prevTx = dependency.get(new Sha256Hash(tx.getIns().get(i).getPrevTxHash()));
                if (prevTx == null) {
                    needToRequest.add(new Sha256Hash(tx.getIns().get(i).getPrevTxHash()));
                } else {
                    if (prevTx.getOuts().size() <= tx.getIns().get(i).getInSn()) {
                        valid = false;
                        break;
                    }
                    byte[] outScript = prevTx.getOuts().get(tx.getIns().get(i).getInSn())
                            .getOutScript();
                    Script pubKeyScript = new Script(outScript);
                    Script script = new Script(tx.getIns().get(i).getInSignature());
                    try {
                        script.correctlySpends(tx, i, pubKeyScript, true);
                        valid &= true;
                    } catch (ScriptException e) {
                        valid &= false;
                    }
                    if (!valid) {
                        break;
                    }
                }
            }
            try {
                tx.verify();
                valid &= true;
            } catch (VerificationException e) {
                valid &= false;
            }
            if (valid && needToRequest.size() == 0) {
                PeerManager.instance().relayedTransaction(this, tx);
                checkDependencyWith(tx);
            } else if (valid && needToRequest.size() > 0) {
                for (Sha256Hash txHash : needToRequest) {
                    if (needToRequestDependencyDict.get(txHash) == null) {
                        HashSet<Tx> txs = new HashSet<Tx>();
                        txs.add(tx);
                        needToRequestDependencyDict.put(txHash, txs);
                    } else {
                        HashSet<Tx> txs = needToRequestDependencyDict.get(txHash);
                        txs.add(tx);
                    }
                }
                sendGetDataMessageWithTxHashesAndBlockHashes(new ArrayList<Sha256Hash>
                        (needToRequest), null);
            }
            */
        }
    }

    private void processGetData(GetDataMessage getdata) {
        log.info("{}: Received getdata message with {} items", getAddress(), getdata.getItems().size());
        ArrayList<InventoryItem> notFound = new ArrayList<InventoryItem>();
        for (InventoryItem item : getdata.getItems()) {
            if (item.type == InventoryItem.Type.Transaction || item.type == InventoryItem.Type.WitnessTransaction) {
                Tx tx = PeerManager.instance().requestedTransaction(this, item.hash);
                if (tx != null) {
                    sendMessage(tx);
                    log.info("Peer {} asked for tx: {} , found {}", getPeerAddress()
                                    .getHostAddress(), Utils.hashToString(item.hash),
                            "hash: " + Utils.hashToString(tx.getTxHash()) + ", " +
                                    "content: " + Utils.bytesToHexString(tx.bitcoinSerialize()));
                    continue;
                } else {
                    log.info("Peer {} asked for tx: {} , not found", getPeerAddress().getHostAddress(), Utils.hashToString(item.hash));
                }
            }
            notFound.add(item);
        }
        if (notFound.size() > 0) {
            sendMessage(new NotFoundMessage(notFound));
        }
    }

    private void processHeaders(HeadersMessage m) throws ProtocolException {
        // Runs in network loop thread for this peer.
        //
        // This method can run if a peer just randomly sends us a "headers" message (should never
        // happen), or more
        // likely when we've requested them as part of chain download using fast catchup. We need
        // to add each block to
        // the chain if it pre-dates the fast catchup time. If we go past it,
        // we can stop processing the headers and
        // request the full blocks from that point on instead.
        log.info("peer[{}:{}] receive {} headers", this.peerAddress.getHostAddress(),
                this.peerPort, m.getBlockHeaders().size());
        if (BlockChain.getInstance() == null) {
            // Can happen if we are receiving unrequested data, or due to programmer error.
            log.warn("Received headers when Peer is not configured with a chain.");
            return;
        }

        if (m.getBlockHeaders() == null || m.getBlockHeaders().size() == 0) {
            return;
        }

        try {
            int lastBlockTime = 0;
//            ArrayList<Block> blocksToRelay = new ArrayList<Block>();
//            for (int i = 0; i < m.getBlockHeaders().size(); i++) {
//                blocksToRelay.add(m.getBlockHeaders().get(i));
//            }
//            for (int i = 0; i < m.getBlockHeaders().size(); i++) {
//                BlockMessage header = m.getBlockHeaders().get(i);
//                // Process headers until we pass the fast catchup time,
//                // or are about to catch up with the head
//                // of the chain - always process the last block as a full/filtered block to kick
//                // us out of the
//                // fast catchup mode (in which we ignore new blocks).
//
//                boolean passedTime = header.getBlock().getBlockTime() >= PeerManager.instance()
//                        .earliestKeyTime;
//                boolean reachedTop = PeerManager.instance().getLastBlockHeight() >= this
//                        .versionLastBlockHeight;
//                if (!passedTime && !reachedTop) {
//                    if (header.getBlock().getBlockTime() > lastBlockTime) {
//                        lastBlockTime = header.getBlock().getBlockTime();
//                        if (lastBlockTime + 7 * 24 * 60 * 60 >= PeerManager.instance()
//                                .earliestKeyTime - 2 * 60 * 60) {
//                            lastHash = header.getBlock().getBlockHash();
//                        }
//                    }
//                    if(!blocksToRelay.contains(header.getBlock())){
//                        blocksToRelay.add(header.getBlock());
//                    }
//                }
//            }
            PeerManager.instance().relayedBlockHeadersForMainChain(this, m.getBlockHeaders());
//            if (lastBlockTime + 7 * 24 * 60 * 60 >= PeerManager.instance().earliestKeyTime - 2 *
//                    60 * 60) {
//                sendGetBlocksMessage(Arrays.asList(new byte[][]{lastHash, firstHash}), null);
//            } else {
//            }
        } catch (VerificationException e) {
            log.warn("Block header verification failed", e);
        }
    }

    // Reject late responses before crediting progress, even if the socket timer has not run yet.
    private boolean checkHeaderTimeout(Block continuingTip, int batchSize) {
        long now = PeerManager.instance().nanoTime();
        long remaining = HEADER_CHECK_WINDOW_MILLIS
                - TimeUnit.NANOSECONDS.toMillis(now - headerWindowStartNanos);
        long idle = TimeUnit.NANOSECONDS.toMillis(now - headerProgressNanos);
        if (remaining <= 0 || idle >= BitherjSettings.PROTOCOL_TIMEOUT) {
            disconnect();
            return false;
        }
        if (continuingTip != null && continuingTip.getBlockNo() > highestCheckedHeight) {
            // Count verified heights across responses, excluding any cached prefix.
            int height = continuingTip.getBlockNo();
            if (highestCheckedHeight < 0) headerWindowHeight = height - batchSize;
            if ((long) height - headerWindowHeight >= HeadersMessage.MAX_HEADERS) {
                headerWindowHeight = height;
                headerWindowStartNanos = now;
                remaining = HEADER_CHECK_WINDOW_MILLIS;
            }
            highestCheckedHeight = height;
            headerProgressNanos = now;
            setSocketTimeout((int) Math.min(remaining, BitherjSettings.PROTOCOL_TIMEOUT));
        }
        return true;
    }

    private void requestMainnetHeadersAfter(Block tip, int batchSize) {
        if (!checkHeaderTimeout(tip, batchSize)) return;
        List<byte[]> locators = Arrays.asList(tip.getBlockHash(), pendingHeaders.anchorParent());
        sendMessage(new GetHeadersMessage(locators, Sha256Hash.ZERO_HASH.getBytes()));
    }

    void requestHeaderCheck() {
        requestHeaderCheck(false);
    }

    void requestRelayHeaderCheck() {
        requestHeaderCheck(true);
    }

    private synchronized void requestHeaderCheck(boolean fromRelay) {
        if (pendingHeaders != null || state == State.Disconnected) return;
        headersSubmitted = false;
        probeBase = initialCheck != null ? initialCheck : PeerManager.instance().cachedHeaders();
        if (probeBase == null) {
            disconnect();
            return;
        }
        probeLocators = probeBase.locators();
        retriedEmptyProbe = false;
        // Each handshake or refresh has its own progress window, including any retries.
        restartedHeaderCheck = false;
        highestCheckedHeight = -1;
        headerWindowStartNanos = headerProgressNanos = PeerManager.instance().nanoTime();
        pendingHeaders = probeBase.restart();
        if (fromRelay) relayChecksSinceProgress++;
        setTimeoutEnabled(true);
        setSocketTimeout(BitherjSettings.PROTOCOL_TIMEOUT);
        sendMessage(new GetHeadersMessage(probeLocators, Sha256Hash.ZERO_HASH.getBytes()));
    }

    boolean checkingHeaders() {
        return pendingHeaders != null;
    }

    private void acceptMainnetHeaders(List<Block> headers) {
        MainnetHeaders candidate = pendingHeaders;
        boolean refresh = state == State.Connected;
        if (!checkHeaderTimeout(null, 0)) return;
        if (headers.isEmpty() && probeBase != null && probeLocators.size() > 1 && !retriedEmptyProbe) {
            retriedEmptyProbe = true;
            probeLocators = probeBase.retryLocators(refresh ? versionLastBlockHeight : versionMessage.bestHeight);
            sendMessage(new GetHeadersMessage(probeLocators, Sha256Hash.ZERO_HASH.getBytes()));
            return;
        }
        if (probeBase != null && !headers.isEmpty()) {
            MainnetHeaders prefix = probeBase.prefix(headers.get(0).getBlockPrev(), probeLocators);
            if (prefix == null && refresh) return; // late wallet response
            probeBase = null;
            probeLocators = null;
            if (prefix != null) pendingHeaders = candidate = prefix;
        }
        if (candidate.tip() != null && !headers.isEmpty()
                && Arrays.equals(headers.get(0).getBlockPrev(), candidate.anchorParent())) {
            // The peer used our fallback locator after a reorg between header batches.
            if (restartedHeaderCheck) {
                disconnect();
                return;
            }
            restartedHeaderCheck = true;
            // Replaying old heights must not renew either timeout.
            headerWindowHeight = highestCheckedHeight;
            candidate = candidate.restart();
            pendingHeaders = candidate;
        }
        // An earlier wallet getheaders response may still be in flight on this connection.
        if (refresh && !headers.isEmpty() && !candidate.followsTip(headers.get(0))) return;
        if (refresh && headers.isEmpty() && candidate.tip() == null && !retriedEmptyProbe) return;
        boolean initial = !refresh && !relayProbe && !candidate.needsReplay();
        try {
            for (Block header : headers) candidate.append(header);
        } catch (VerificationException invalid) {
            if (!refresh && !relayProbe) {
                if (initial && initialCheck == null) suggestedHeight = candidate.firstHeight;
                rejectedReplay = candidate.missingRestoreTip(versionMessage.bestHeight);
                disconnect();
                return;
            }
            throw invalid;
        }
        int batchSize = headers.size();
        if (initial && batchSize < HeadersMessage.MAX_HEADERS &&
                (initialCheck != null || candidate.firstHeight == PeerManager.instance().getLastBlockHeight())) {
            int height = candidate.suggestedHeight(versionMessage.bestHeight, headers.isEmpty());
            if (height != 0) {
                if (initialCheck == null) suggestedHeight = height;
                disconnect();
                return;
            }
        }
        Block tip = candidate.tip();
        if (tip == null || (!refresh && headers.isEmpty() && tip.getBlockNo() < versionMessage.bestHeight)) {
            rejectedReplay = !refresh && candidate.missingRestoreTip(versionMessage.bestHeight);
            disconnect();
        } else if (batchSize == HeadersMessage.MAX_HEADERS || (!refresh && tip.getBlockNo() < versionMessage.bestHeight)) {
            requestMainnetHeadersAfter(tip, batchSize);
        } else {
            if (!checkHeaderTimeout(null, 0)) return;
            headersSubmitted = true;
            setTimeoutEnabled(false);
            // Later block requests reuse this socket's configured timeout.
            setSocketTimeout(BitherjSettings.PROTOCOL_TIMEOUT);
            if (refresh) {
                PeerManager.instance().peerHeadersVerified(this, candidate);
            } else if (candidate.needsReplay() || initialCheck != null) {
                PeerManager.instance().verifyRestoredHeaders(this, candidate);
            } else {
                finishInitialHeaders(candidate);
            }
        }
    }

    void finishInitialHeaders(MainnetHeaders candidate) {
        if (state != State.Connecting || !finishHeaderCheck(candidate)) return;
        state = State.Connected;
        PeerManager.instance().peerConnected(this);
        ping();
    }

    synchronized boolean finishHeaderCheck(MainnetHeaders candidate) {
        if (candidate != pendingHeaders) return false;
        boolean advanced = verifiedHeaders == null || candidate.compareWork(verifiedHeaders) > 0;
        if (advanced) relayChecksSinceProgress = 0;
        needsHeaderRefresh = !advanced
                && !Arrays.equals(candidate.tip().getBlockHash(), verifiedHeaders.tip().getBlockHash());
        if (!needsHeaderRefresh) {
            verifiedHeaders = candidate;
            versionLastBlockHeight = candidate.tip().getBlockNo();
        }
        pendingHeaders = null;
        if (!synchronising && !requestedBlocks.isEmpty()) setTimeoutEnabled(true);
        return true;
    }

    // Only evaluated after the manager has accepted the response to the current check.
    boolean repeatedRelayChecksWithoutProgress() {
        return relayChecksSinceProgress >= 2;
    }

    MainnetHeaders verifiedHeaders() {
        return verifiedHeaders;
    }

    // The wallet can catch up within a proof whose tip has not changed.
    void recordWalletProgress() {
        relayChecksSinceProgress = 0;
    }

    void recordAcceptedHeader(Block block) {
        if (verifiedHeaders.followsTip(block)) {
            verifiedHeaders.append(block);
            relayChecksSinceProgress = 0;
            versionLastBlockHeight = block.getBlockNo();
        }
    }

    int compareChainWork(Peer other) {
        return verifiedHeaders.compareWork(other.verifiedHeaders);
    }

    private void processVersionMessage(VersionMessage version) {
        if (sentVerAck || state != State.Connecting) {
            disconnect();
            return;
        }
        this.versionMessage = version;
        this.version = version.clientVersion;
        // Public SPV peers must accept filterload. A user-configured node may grant
        // Bloom access individually without advertising NODE_BLOOM to everyone.
        if ((!customPeer && !version.isBloomFilteringSupported())
                || (relayProbe && version.clientVersion < FeeFilterMessage.MIN_PROTOCOL_VERSION)) {
            disconnect();
            return;
        }
        log.debug("Peer " + getPeerAddress().getHostAddress() + " got version : " + version.toString());
        if (this.version < BitherjSettings.MIN_PROTO_VERSION) {
            disconnect();
            return;
        }
        if (!version.canRelayTx()) {
            log.info("Peer " + getPeerAddress().getHostAddress() + " can not relay tx, give up.");
            disconnect();
            return;
        }
        peerServices = version.localServices;
        peerTimestamp = (int) version.time;
        userAgent = version.subVer;

        if ((peerServices & (VersionMessage.NODE_BITCOIN_CASH | VersionMessage.NODE_BLAKE2B)) != 0) {
            log.info("{}: Peer follows an incompatible block chain.", this);
            disconnect();
            return;
        }

        sendMessage(new VersionAck());
        sentVerAck = true;
    }

    public boolean getDownloadData() {
        if (PeerManager.instance().getDownloadingPeer() != null) {
            return equals(PeerManager.instance().getDownloadingPeer());
        } else {
            return false;
        }
    }

    private void processPong(PongMessage m) {
        // Iterates over a snapshot of the list, so we can run unlocked here.
        if (m.getNonce() == nonce) {
            if (pingStartTime > 0) {
                if (pingTime > 0) {
                    pingTime = (long) (pingTime * 0.5f + (new Date().getTime() - pingStartTime) * 0.5f);
                } else {
                    pingTime = new Date().getTime() - pingStartTime;
                }
                pingStartTime = 0;
            }
            log.info("Peer " + getPeerAddress().getHostAddress() + " receive pong, ping time: " + pingTime);
        }
    }

    private void ping() {
        if (state != State.Connected) {
            return;
        }
        sendMessage(new PingMessage(nonce));
        pingStartTime = new Date().getTime();
    }

    private void sendVersionMessage() {
        sendMessage(new VersionMessage((int) PeerManager.instance().getLastBlockHeight(), false));
        log.info("Send version message to peer {}", getPeerAddress().getHostAddress());
    }

    private void processAlert(AlertMessage m) {
        try {
            if (m.isSignatureValid()) {
                log.info("Received alert from peer {}: {}", toString(), m.getStatusBar());
            } else {
                log.warn("Received alert with invalid signature from peer {}: {}", toString(),
                        m.getStatusBar());
            }
        } catch (Throwable t) {
            // Signature checking can FAIL on Android platforms before Gingerbread apparently due
            // to bugs in their
            // Sha256Hash implementations! See issue 160 for discussion. As alerts are just
            // optional and not that
            // useful, we just swallow the error here.
            log.error("Failed to check signature: bug in platform libraries?", t);
        }
    }

    private void processReject(RejectMessage m) {
        exceptionCaught(new ProtocolException("Peer " + getPeerAddress().getHostAddress() + " " +
                "Rejected. \n" + m.toString()));
    }

    void refreshBloomFilterAndMempool(BloomFilter filter) {
        if (state != State.Connected) return;
        // An earlier announcement may have been discarded before the address was in the wallet.
        synchronized (knownTxHashes) {
            knownTxHashes.clear();
        }
        sendFilterLoadMessage(filter);
        sendMemPoolMessage();
    }

    public void sendFilterLoadMessage(BloomFilter filter) {
        if (state != State.Connected || filter == null) {
            return;
        }
        filterBlockCount = 0;
        log.info("Peer {} send bloom filter", getPeerAddress().getHostAddress());
        bloomFilterSent = true;
        sendMessage(filter);
    }

    void watchPayment(Sha256Hash txid) {
        if (state != State.Connected || !bloomFilterSent) return;
        synchronized (filterReloads) {
            if (!filterReloads.isEmpty()) {
                for (List<Sha256Hash> additions : filterReloads) additions.add(txid);
                return;
            }
        }
        sendMessage(new FilterAddMessage(txid));
    }

    // Unlike manager-initiated loads, a periodic load can race with an announcement.
    // Register before reading the wallet and drain before getdata. Never hold the
    // monitor during a wallet read or socket write.
    private boolean reloadBlockFilter() {
        List<Sha256Hash> additions = new ArrayList<>();
        synchronized (filterReloads) {
            filterReloads.add(additions);
        }
        BloomFilter filter;
        try {
            PeerManager manager = PeerManager.instance();
            manager.requestBloomFilterRecalculate();
            filter = manager.bloomFilterForPeer(this);
            if (filter == null || state != State.Connected) return false;
            sendFilterLoadMessage(filter);
        } finally {
            synchronized (filterReloads) {
                filterReloads.remove(additions);
            }
        }
        for (Sha256Hash txid : additions) {
            if (state != State.Connected) return false;
            if (!filter.contains(txid.getBytes())) sendMessage(new FilterAddMessage(txid));
        }
        return state == State.Connected;
    }

    public void sendMemPoolMessage() {
        if (state != State.Connected) {
            return;
        }
        sendMessage(new MemoryPoolMessage());
    }

    public void sendGetAddrMessage() {
        if (state != State.Connected) {
            return;
        }
        sendMessage(new GetAddrMessage());
    }

    public void sendInvMessageWithTxHash(Sha256Hash txHash) {
        announceTransaction(txHash);
    }

    boolean announceTransaction(Sha256Hash txHash) {
        if (state != State.Connected) {
            return false;
        }
        InventoryMessage m = new InventoryMessage();
        Tx tx = AbstractDb.txProvider.getTxDetailByTxHash(txHash.getBytes());
        if (tx == null) {
            tx = AbstractDb.txProvider.getTxDetailByTxHash(txHash.getBytes());
        }
        if (tx == null) {
            return false;
        }
        // BIP 144 uses the witness flag in getdata only. Announce the ordinary txid.
        m.addTransaction(tx, false);
        log.info("Peer {} send inv with tx {}", getPeerAddress().getHostAddress(),
                Utils.hashToString(txHash.getBytes()));
        sendMessage(m);
        return true;
    }

    public void refetchBlocksFrom(Sha256Hash blockHash) {
        if (!currentBlockHashes.contains(blockHash)) {
            return;
        }
        Iterator<Sha256Hash> iterator = currentBlockHashes.iterator();
        while (iterator.hasNext()) {
            Sha256Hash hash = iterator.next();
            iterator.remove();
            if (blockHash.equals(hash)) {
                break;
            }
        }
        log.info("Peer {} refetch {} blocks from {}", getPeerAddress().getHostAddress(), currentBlockHashes.size(), Utils.hashToString(blockHash.getBytes()));
        sendGetDataMessageWithTxHashesAndBlockHashes(null, new ArrayList<Sha256Hash>(currentBlockHashes));
    }

    public synchronized void sendGetHeadersMessage(List<byte[]> locators, byte[] hashStop) {
        if (state != State.Connected || checkingHeaders()) {
            return;
        }
        GetHeadersMessage m = new GetHeadersMessage(locators, hashStop == null ? Sha256Hash
                .ZERO_HASH.getBytes() : hashStop);
        log.info("Peer {} send get header message", getPeerAddress().getHostAddress());
        sendMessage(m);
    }

    public void sendGetHeadersMessage(List<Sha256Hash> locators, Sha256Hash hashStop) {
        ArrayList<byte[]> ls = new ArrayList<byte[]>();
        for (Sha256Hash i : locators) {
            ls.add(i.getBytes());
        }
        sendGetHeadersMessage(ls, hashStop == null ? null : hashStop.getBytes());
    }

    public void sendGetBlocksMessage(List<byte[]> locators, byte[] hashStop) {
        if (state != State.Connected || checkingHeaders()) {
            return;
        }
        GetBlocksMessage m = new GetBlocksMessage(locators, hashStop == null ? Sha256Hash
                .ZERO_HASH.getBytes() : hashStop);
        log.info("Peer {} send get blocks message", getPeerAddress().getHostAddress());
        sendMessage(m);
    }

    public void sendGetBlocksMessage(List<Sha256Hash> locators, Sha256Hash hashStop) {
        ArrayList<byte[]> ls = new ArrayList<byte[]>();
        for (Sha256Hash i : locators) {
            ls.add(i.getBytes());
        }
        sendGetBlocksMessage(ls, hashStop == null ? null : hashStop.getBytes());
    }

    public void sendGetDataMessageWithTxHashesAndBlockHashes(List<Sha256Hash> txHashes,
                                                             List<Sha256Hash> blockHashes) {
        if (state != State.Connected) {
            return;
        }
        GetDataMessage m = new GetDataMessage();
        if (blockHashes != null) {
            for (Sha256Hash hash : blockHashes) {
                m.addFilteredBlock(hash.getBytes());
            }
            trackBlockRequests(blockHashes);
        }
        if (txHashes != null) {
            for (Sha256Hash hash : txHashes) {
                m.addTransaction(hash.getBytes(), versionMessage.isWitnessSupported());
            }
        }
        int blochHashCount = 0;
        if (blockHashes != null) {
            blochHashCount = blockHashes.size();
        }

        if (filterBlockCount + blochHashCount > BLOOMFILTER_UPDATE_BLOCK_INTERVAL) {
            log.info("{} rebuilding bloom filter after {} blocks",
                    getPeerAddress().getHostAddress(), filterBlockCount);
            if (!reloadBlockFilter()) return;
        }

        filterBlockCount += blochHashCount;
        log.info("Peer {} send get data message with {} tx and & {} block",
                getPeerAddress().getHostAddress(), txHashes == null ? 0 : txHashes.size(),
                blochHashCount);
        sendMessage(m);
    }


    // Bulk sync has a manager timeout. Between syncs, hold sending until the wallet has
    // processed the requested filtered blocks, including their matched transactions.
    private synchronized void trackBlockRequests(List<Sha256Hash> hashes) {
        if (hashes.isEmpty()) return;
        if (!synchronising && !checkingHeaders() && requestedBlocks.isEmpty()) setTimeoutEnabled(true);
        for (Sha256Hash hash : hashes) requestedBlocks.put(hash, BlockRequest.Pending);
    }

    synchronized boolean finishedBlockRequest(Sha256Hash hash) {
        if (requestedBlocks.remove(hash) == null) return false;
        if (!synchronising && !checkingHeaders()) setTimeoutEnabled(!requestedBlocks.isEmpty());
        return true;
    }

    synchronized void deferBlockRequest(Block block) {
        Sha256Hash hash = new Sha256Hash(block.getBlockHash());
        if (requestedBlocks.containsKey(hash)) {
            requestedBlocks.put(hash, block.getTxHashes() != null && block.getTxHashes().isEmpty()
                    ? BlockRequest.DeferredWithoutMatches : BlockRequest.DeferredWithMatches);
        }
    }

    void resolveDeferredBlock(Sha256Hash hash) {
        synchronized (this) {
            BlockRequest request = requestedBlocks.get(hash);
            if (request == null || request == BlockRequest.Pending || checkingHeaders() || state != State.Connected) return;
            if (request == BlockRequest.DeferredWithoutMatches) {
                finishedBlockRequest(hash);
                return;
            }
            if (needsHeaderRefresh) return;
        }
        // The other peer's filter may have matched different transactions.
        sendGetDataMessageWithTxHashesAndBlockHashes(null, Collections.singletonList(hash));
    }

    synchronized List<Sha256Hash> deferredBlockHashes() {
        List<Sha256Hash> hashes = new ArrayList<Sha256Hash>();
        for (Map.Entry<Sha256Hash, BlockRequest> entry : requestedBlocks.entrySet()) {
            if (entry.getValue() != BlockRequest.Pending) hashes.add(entry.getKey());
        }
        return hashes;
    }

    synchronized boolean hasPendingBlockRequests() {
        return !requestedBlocks.isEmpty();
    }

    public void connectFail() {
        AbstractDb.peerProvider.removePeer(getPeerAddress());
    }

    public void connectError() {
        AbstractDb.peerProvider.removePeer(getPeerAddress());
    }


    public void connectSucceed() {
        peerConnectedCnt = 1;
        peerTimestamp = (int) (new Date().getTime() / 1000);
        AbstractDb.peerProvider.connectSucceed(getPeerAddress());
        sendFilterLoadMessage(PeerManager.instance().bloomFilterForPeer(this));
    }

    @Override
    public void connectionClosed() {
        synchronized (this) {
            state = State.Disconnected;
            cancelWitnessBlock();
            requestedBlocks.clear();
            setTimeoutEnabled(false);
        }
        PeerManager.instance().peerDisconnected(this, closeReason);
    }

    @Override
    protected void timeoutOccurred() {
        PeerManager.instance().peerDisconnected(this, DisconnectReason.Timeout);
        super.timeoutOccurred();
    }

    @Override
    protected void exceptionCaught(Exception e) {
        super.exceptionCaught(e);
        if (e instanceof ProtocolException) {
            PeerManager.instance().peerDisconnected(this, DisconnectReason.NoneProtocol);
        } else {
            PeerManager.instance().peerDisconnected(this, DisconnectReason.NoneProtocol);
        }
    }

    @Override
    public void connectionOpened() {
        if (state == State.Disconnected) {
            disconnect();
            return;
        }
        sendVersionMessage();
    }

    @Override
    public boolean equals(Object o) {
        if (o instanceof Peer) {
            Peer item = (Peer) o;
            return Utils.parseLongFromAddress(getPeerAddress()) == Utils.parseLongFromAddress(item.getPeerAddress());
        } else {
            return false;
        }
    }

    @Override
    public int hashCode() {
        return getPeerAddress().hashCode();
    }

    public InetAddress getPeerAddress() {
        return peerAddress;
    }

    public void setPeerAddress(InetAddress peerAddress) {
        this.peerAddress = peerAddress;
    }

    public int getPeerTimestamp() {
        return peerTimestamp;
    }

    public void setPeerTimestamp(int peerTimestamp) {
        this.peerTimestamp = peerTimestamp;
    }

    public int getPeerPort() {
        return peerPort;
    }

    public void setPeerPort(int peerPort) {
        this.peerPort = peerPort;
    }

    public long getPeerServices() {
        return peerServices;
    }

    public void setPeerServices(long peerServices) {
        this.peerServices = peerServices;
    }

    public int getPeerConnectedCnt() {
        return peerConnectedCnt;
    }

    public void setPeerConnectedCnt(int peerConnectedCnt) {
        this.peerConnectedCnt = peerConnectedCnt;
    }

    public long getVersionLastBlockHeight() {
        return versionLastBlockHeight;
    }

    public long getDisplayLastBlockHeight() {
        return state == State.Connected ? versionLastBlockHeight : 0;
    }

    public int getClientVersion() {
        return version;
    }

    public String getSubVersion() {
        return userAgent;
    }

    public boolean getSynchronising() {
        return this.synchronising;
    }

    public synchronized void setSynchronising(boolean synchronising) {
        if (this.synchronising == synchronising) return;
        if (synchronising) {
            syncStartBlockNo = BlockChain.getInstance().getLastBlock().getBlockNo();
            syncStartPeerBlockNo = this.getDisplayLastBlockHeight();
            syncBlocks = new ArrayList<Block>();
            syncBlockHashes = new ArrayList<Sha256Hash>();
        }
        synchronisingBlockCount = 0;
        this.synchronising = synchronising;
        if (state == State.Connected && !checkingHeaders() && !requestedBlocks.isEmpty()) {
            setTimeoutEnabled(!synchronising);
        }
    }
}
