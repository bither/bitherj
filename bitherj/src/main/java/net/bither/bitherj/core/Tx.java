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

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.crypto.ECKey;
import net.bither.bitherj.crypto.TransactionSignature;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.exception.ScriptException;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.message.BlockMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.script.Script;
import net.bither.bitherj.script.ScriptBuilder;
import net.bither.bitherj.script.ScriptOpCodes;
import net.bither.bitherj.utils.DateTimeUtils;
import net.bither.bitherj.utils.HDAccountUtils;
import net.bither.bitherj.utils.PrivateKeyUtil;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.UnsafeByteArrayOutputStream;
import net.bither.bitherj.utils.Utils;
import net.bither.bitherj.utils.VarInt;

import org.json.JSONArray;
import org.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.spongycastle.crypto.params.KeyParameter;
import org.spongycastle.math.ec.ECPoint;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import static com.google.common.base.Preconditions.checkArgument;
import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.base.Preconditions.checkState;
import static net.bither.bitherj.utils.Utils.doubleDigest;
import static net.bither.bitherj.utils.Utils.uint32ToByteStreamLE;
import static net.bither.bitherj.utils.Utils.uint64ToByteStreamLE;

public class Tx extends Message implements Comparable<Tx> {
    public enum TxNotificationType {
        txSend(0),
        txReceive(1),
        txDoubleSpend(2),
        txFromApi(3);

        private int mVal;

        private TxNotificationType(int val) {
            this.mVal = val;
        }

        public int getValue() {
            return this.mVal;
        }
    }

    public enum SourceType {
        network(0),
        self(1);

        private int mVal;

        private SourceType(int val) {
            this.mVal = val;
        }

        public int getValue() {
            return this.mVal;
        }
    }

    private static final Logger log = LoggerFactory.getLogger(Tx.class);

    /**
     * Threshold for lockTime: below this value it is interpreted as block number,
     * otherwise as timestamp. *
     */
    public static final int LOCKTIME_THRESHOLD = 500000000; // Tue Nov  5 00:53:20 1985 UTC

    /**
     * How many bytes a transaction can be before it won't be relayed anymore. Currently 100kb.
     */
    public static final int MAX_STANDARD_TX_SIZE = 100 * 1024;

    /**
     * If fee is lower than this value (in satoshis), a default reference client will treat it as
     * if there were no fee.
     * Currently this is 10000 satoshis.
     */
    public static final long REFERENCE_DEFAULT_MIN_TX_FEE = 1000;

    /**
     * Any standard (ie pay-to-address) output smaller than this value (in satoshis) will most
     * likely be rejected by the network.
     * This is calculated by assuming a standard output will be 34 bytes,
     * and then using the formula used in
     */
    public static final long MIN_NONDUST_OUTPUT = 546;


    public Tx() {
        this.ins = new ArrayList<In>();
        this.outs = new ArrayList<Out>();
        this.blockNo = TX_UNCONFIRMED;
        this.txVer = TX_VERSION;
        this.txLockTime = TX_LOCKTIME;
        this.txTime = (int) (new Date().getTime() / 1000);
    }

    public Tx(JSONObject txJsonObject, String unspentOutAddress) {
        this.blockNo = txJsonObject.getInt("block_height");
        this.txHash = Utils.reverseBytes(Utils.hexStringToByteArray(txJsonObject.getString("hash")));
        this.txTime = txJsonObject.getInt("created_at");
        this.txVer = txJsonObject.getInt("version");
        this.txLockTime = txJsonObject.getLong("lock_time");
        JSONArray inJsonArray = txJsonObject.getJSONArray("inputs");
        this.ins = new ArrayList<In>();
        for (int i = 0; i < inJsonArray.length(); i++) {
            JSONObject inJsonObject = inJsonArray.getJSONObject(i);
            In in = new In(this, inJsonObject);
            in.setInSn(i);
            this.ins.add(in);
        }

        JSONArray outJsonArray = txJsonObject.getJSONArray("outputs");
        this.outs = new ArrayList<Out>();
        for (int i = 0; i < outJsonArray.length(); i++) {
            JSONObject outJsonObject = outJsonArray.getJSONObject(i);
            Out out = new Out(this, outJsonObject, unspentOutAddress);
            out.setOutSn(i);
            this.outs.add(out);
        }
        this.blockHash = Utils.hexStringToByteArray(txJsonObject.getString("block_hash"));
    }

    public Tx(JSONObject blockchairTxJsonObject, JSONObject transactionJson) {
        this.blockNo = transactionJson.getInt("block_id");
        this.txHash = Utils.reverseBytes(Utils.hexStringToByteArray(transactionJson.getString("hash")));
        this.txTime = DateTimeUtils.getBlockchairDateTimestamp(transactionJson.getString("time"));
        this.txVer = transactionJson.getInt("version");
        this.txLockTime = transactionJson.getLong("lock_time");
        JSONArray inJsonArray = blockchairTxJsonObject.getJSONArray("inputs");
        this.ins = new ArrayList<In>();
        for (int i = 0; i < inJsonArray.length(); i++) {
            JSONObject inJsonObject = inJsonArray.getJSONObject(i);
            In in = new In(inJsonObject, this);
            in.setInSn(i);
            this.ins.add(in);
        }

        JSONArray outJsonArray = blockchairTxJsonObject.getJSONArray("outputs");
        this.outs = new ArrayList<Out>();
        for (int i = 0; i < outJsonArray.length(); i++) {
            JSONObject outJsonObject = outJsonArray.getJSONObject(i);
            Out out = new Out(this, outJsonObject);
            out.setOutSn(i);
            this.outs.add(out);
        }
    }

    public Tx(Tx tx) {
        this(tx.bitcoinSerialize());
    }

    public Tx(byte[] msg) {
        this(msg, 0, msg.length);
    }

    public Tx(byte[] msg, boolean isDetectBcc, Coin coin) {
        this(msg, 0, msg.length,isDetectBcc, coin);
    }

    public Tx(byte[] msg, int offset, int length) {
        super(msg, offset, length);
        blockNo = TX_UNCONFIRMED;
        this.txTime = (int) (new Date().getTime() / 1000);
    }

    public Tx(byte[] msg, int offset, int length, boolean isDetectBcc, Coin coin) {
        super(msg, offset, length);
        blockNo = TX_UNCONFIRMED;
        this.txTime = (int) (new Date().getTime() / 1000);
        this.isDetectBcc = isDetectBcc;
        this.coin = coin;
    }

    public static final int TX_UNCONFIRMED = Integer.MAX_VALUE;
    public static final long TX_VERSION = 1l;
    public static final long TX_LOCKTIME = 0l;
    public static final int TX_MARKER = 0;
    public static final int TX_FLAG = 1;

    private int blockNo;
    private byte[] txHash;
    private int txTime;
    private long txVer;
    private long txLockTime;
    private int source;
    private int sawByPeerCnt;
    private List<In> ins;
    private List<Out> outs;
    private Coin coin = Coin.BTC;
    private boolean isDetectBcc = false;
    private byte[] blockHash;
    private int txMark;
    private int txFlag;
    private List<byte[]> witnesses = new ArrayList<byte[]>();
    private boolean isSegwitAddress = false;
    private boolean isSigned = false;
    private long estimationTxSize;

//    public int length;

    private transient int optimalEncodingMessageSize;
    private transient int strippedSize;

    int getStrippedSize() {
        return strippedSize;
    }

    public Coin getCoin() {
        return coin;
    }

    public void setCoin(Coin coin) {
        this.coin = coin;
    }

    public int getBlockNo() {
        return blockNo;
    }

    public void setBlockNo(int blockNo) {
        this.blockNo = blockNo;
    }

    public byte[] getBlockHash() {
        return blockHash;
    }

    public void setBlockHash(byte[] blockHash) {
        this.blockHash = blockHash;
    }

    public void setEstimationTxSize(long estimationTxSize) {
        this.estimationTxSize = estimationTxSize;
    }

    public long getEstimationTxSize() {
        return estimationTxSize;
    }

    /**
     * Returns the transaction hash as you see them in the block explorer.
     */
    public byte[] getTxHash() {
        if (txHash == null) {
            byte[] bits = bitcoinSerialize();
            txHash = doubleDigest(bits);
        }
        return txHash;
    }

    public void recalculateTxHash() {
        byte[] bits = bitcoinSerialize();
        this.txHash = doubleDigest(bits);
        for (In in : this.getIns()) {
            in.setTx(this);
        }
        for (Out out : this.getOuts()) {
            out.setTx(this);
        }
    }

    public void setTxHash(byte[] txHash) {
        this.txHash = txHash;
    }

    public int getTxTime() {
        return txTime;
    }

    public void setTxTime(int txTime) {
        this.txTime = txTime;
    }

    public long getTxVer() {
        return txVer;
    }

    public void setTxVer(long txVer) {
        this.txVer = txVer;
    }

    public long getTxLockTime() {
        return txLockTime;
    }

    public void setTxLockTime(long txLockTime) {
        this.txLockTime = txLockTime;
    }

    public int getSource() {
        return source;
    }

    public void setSource(int source) {
        this.source = source;
    }

    public List<In> getIns() {
        for (In btIn : this.ins) {
            if (btIn.getTx() == null) {
                btIn.setTx(this);
            }
        }
        return ins;
    }

    public void setIns(List<In> ins) {
        this.ins = ins;
    }

    public List<Out> getOuts() {
        for (Out out : this.outs) {
            if (out.getTx() == null) {
                out.setTx(this);
            }
        }
        return outs;
    }

    public void setOuts(List<Out> outs) {
        this.outs = outs;
    }

    public boolean isDetectBcc() {
        return isDetectBcc;
    }

    public void setDetectBcc(boolean detectBcc) {
        isDetectBcc = detectBcc;
    }

    public int getSawByPeerCnt() {
        return sawByPeerCnt;
    }

    public void setSawByPeerCnt(int sawByPeerCnt) {
        this.sawByPeerCnt = sawByPeerCnt;
    }

    public void setIsSegwitAddress(boolean isSegwitAddress) {
        this.isSegwitAddress = isSegwitAddress;
    }

    public boolean isSegwitAddress() {
        return isSegwitAddress;
    }

    public void setWitnesses(List<byte[]> witnesses) {
        this.witnesses = witnesses;
    }

    public void setIsSigned(boolean isSigned) {
        this.isSigned = isSigned;
    }

    public void sawByPeer() {
        AbstractDb.txProvider.txSentBySelfHasSaw(getTxHash());
        setSawByPeerCnt(getSawByPeerCnt() + 1);
    }

    @Override
    public boolean equals(Object o) {
        if (o instanceof Tx) {
            Tx item = (Tx) o;
            if (getBlockNo() == item.getBlockNo() &&
                    Arrays.equals(getTxHash(), item.getTxHash()) &&
                    getSource() == item.getSource() &&
                    getSawByPeerCnt() == item.getSawByPeerCnt() &&
                    getTxTime() == item.getTxTime() &&
                    getTxVer() == item.getTxVer() &&
                    getTxLockTime() == item.getTxLockTime()) {
                if (getIns().size() != item.getIns().size()) {
                    return false;
                } else {
                    for (int i = 0;
                         i < getIns().size();
                         i++) {
                        if (!getIns().get(i).equals(item.getIns().get(i))) {
                            return false;
                        }
                    }
                }
                if (getOuts().size() == item.getOuts().size()) {
                    for (int i = 0;
                         i < getOuts().size();
                         i++) {
                        if (!getOuts().get(i).equals(item.getOuts().get(i))) {
                            return false;
                        }
                    }
                }
                return true;

            }
        }
        return false;

    }

    @Override
    public int compareTo(@Nonnull Tx tx) {
        if (this.getBlockNo() != tx.getBlockNo()) {
            return tx.getBlockNo() - this.getBlockNo();
        } else {
            boolean isTx2AfterTx1 = false;
            for (In in : tx.getIns()) {
                if (Arrays.equals(in.getPrevTxHash(), this.getTxHash())) {
                    isTx2AfterTx1 = true;
                    break;
                }
            }
            if (isTx2AfterTx1) {
                return 1;
            }
            boolean isTx1AfterTx2 = false;
            for (In in : this.getIns()) {
                if (Arrays.equals(in.getPrevTxHash(), tx.getTxHash())) {
                    isTx1AfterTx2 = true;
                }
            }
            if (isTx1AfterTx2) {
                return -1;
            }
            return tx.getTxTime() - this.getTxTime();
        }
    }

    public String getFirstOutAddressOtherThanChange(String changeAddress) {
        if (getOuts().size() > 0) {
            if (isCoinBase()) {
                return getOuts().get(0).getOutAddress();
            }
            for (Out out : getOuts()) {
                if (!Utils.compareString(out.getOutAddress(), getFromAddress()) && !Utils
                        .compareString(out.getOutAddress(), changeAddress)) {
                    return out.getOutAddress();
                }
            }
            return getOuts().get(0).getOutAddress();
        }
        return null;
    }

    public String getFirstOutAddress() {
        return getFirstOutAddressOtherThanChange(null);
    }

    public String getFromAddress() {
        if (getIns() == null || getIns().isEmpty() || isCoinBase()) return null;
        return getIns().get(0).getFromAddress();
    }

    public long amountSentToAddress(String address) {
        long amount = 0;
        for (Out out : getOuts()) {
            if (Utils.compareString(out.getOutAddress(coin), address)) {
                amount += out.getOutValue();
            }
        }
        return amount;
    }

    public long getFee() {
        long amount = 0;
        for (In in : getIns()) {
            Tx preTx = AbstractDb.txProvider.getTxDetailByTxHash(in.getPrevTxHash());
            boolean hasOut = false;
            for (Out out : preTx.getOuts()) {
                if (in.getPrevOutSn() == out.getOutSn()) {
                    amount += out.getOutValue();
                    hasOut = true;
                }

            }
            if (!hasOut) {
                return Long.MAX_VALUE;
            }
        }
        for (Out out : getOuts()) {
            amount -= out.getOutValue();
        }
        return amount;
    }

    public String getHashAsString() {
        return Utils.hashToString(getTxHash());
    }

    public Date getTxDate() {
        return new Date((long) getTxTime() * 1000);
    }

    protected void parse() throws ProtocolException {
        // In a full block the next transaction begins immediately after this one's lock time.
        cursor = offset;
        txVer = readUint32();
        optimalEncodingMessageSize = 4;
        int inputsStart = cursor;
        long numInputs = readVarInt();
        optimalEncodingMessageSize += VarInt.sizeOf(numInputs);
        if (numInputs == TX_MARKER) {
            if (readVarInt() != TX_FLAG) throw new ProtocolException("Invalid transaction flag");
            isSegwitTx = true;
            inputsStart = cursor;
            numInputs = readVarInt();
            optimalEncodingMessageSize += 1 + VarInt.sizeOf(numInputs);
        }
        if (numInputs <= 0 || numInputs > (bytes.length - cursor) / 41) {
            throw new ProtocolException("Invalid transaction input count");
        }
        this.ins = new ArrayList<In>((int) numInputs);
        for (int i = 0;
             i < numInputs;
             i++) {
            In in = new In(this, bytes, cursor);
            in.setInSn(i);
            this.ins.add(in);
            long scriptLen = readVarInt(In.OUTPOINT_MESSAGE_LENGTH);
            optimalEncodingMessageSize += In.OUTPOINT_MESSAGE_LENGTH + VarInt.sizeOf(scriptLen) +
                    scriptLen + 4;
            cursor += scriptLen + 4;
        }
        // Now the outputs
        long numOutputs = readVarInt();
        if (numOutputs < 0 || numOutputs > (bytes.length - cursor) / 9) {
            throw new ProtocolException("Invalid transaction output count");
        }
        optimalEncodingMessageSize += VarInt.sizeOf(numOutputs);
        this.outs = new ArrayList<Out>((int) numOutputs);
        for (int i = 0;
             i < numOutputs;
             i++) {
            Out out = new Out(this, bytes, cursor);
            out.setOutSn(i);
            this.outs.add(out);
            long scriptLen = readVarInt(8);
            optimalEncodingMessageSize += 8 + VarInt.sizeOf(scriptLen) + scriptLen;
            cursor += scriptLen;
        }
        int inputsAndOutputsSize = cursor - inputsStart;
        strippedSize = 4 + inputsAndOutputsSize + 4;
        if (isSegwitTx) {
            for (In in : ins) {
                readInputWitness(in);
            }
        }
        txLockTime = readUint32();
        optimalEncodingMessageSize += 4;
        length = cursor - offset;

        // The inventory and the block merkle tree identify a tx without its witness.
        if (isSegwitTx) {
            byte[] stripped = new byte[strippedSize];
            System.arraycopy(bytes, offset, stripped, 0, 4);
            System.arraycopy(bytes, inputsStart, stripped, 4, inputsAndOutputsSize);
            System.arraycopy(bytes, cursor - 4, stripped, 4 + inputsAndOutputsSize, 4);
            txHash = doubleDigest(stripped);
        } else {
            txHash = doubleDigest(bytes, offset, length);
        }
        for (In in : ins) {
            in.setTxHash(txHash);
        }
        for (Out out : outs) {
            out.setTxHash(txHash);
        }
    }

    private void readInputWitness(In in) throws ProtocolException {
        long count = readVarInt();
        // Each item needs at least a length byte, followed by the transaction lock time.
        if (count < 0 || count > bytes.length - cursor - 4) {
            throw new ProtocolException("Invalid witness item count");
        }
        optimalEncodingMessageSize += VarInt.sizeOf(count);
        for (int i = 0; i < count; i++) {
            long size = readVarInt();
            if (size < 0 || size > bytes.length - cursor - 4) {
                throw new ProtocolException("Invalid witness item length");
            }
            optimalEncodingMessageSize += VarInt.sizeOf(size) + size;
            if (count == 1 && size == 32 && in.isCoinBase()) {
                in.setWitness(readBytes(32)); // BIP141 witness reserved value
            } else if (count == 2 && i == 1 && (size == 33 || size == 65)
                    && (in.getInSignature() == null || in.getInSignature().length == 0)) {
                byte[] pub = readBytes((int) size);
                if (ECKey.isPubKeyCanonical(pub)) {
                    byte[] program = new ScriptBuilder().smallNum(0)
                            .data(Utils.sha256hash160(pub)).build().getProgram();
                    in.setPrevOutScript(program);
                    in.setInSignature(program);
                }
            } else {
                cursor += (int) size;
            }
        }
    }

    public boolean isSegwitTx() {
        return isSegwitTx;
    }

    // Parsing a transaction does not retain the witness stacks. Database rows also
    // lose the SegWit flags, so check each input, including those in mixed payments.
    boolean hasRequiredWitnesses() {
        boolean includeWitness = isSigned && isSegwitAddress;
        if (!includeWitness && (isSegwitTx || isSegwitAddress)) return false;
        if (includeWitness && (witnesses == null || witnesses.size() != ins.size())) return false;
        for (int i = 0; i < ins.size(); i++) {
            byte[] script = ins.get(i).getInSignature();
            if (script == null) return false;
            if (includeWitness) {
                byte[] stack = witnesses.get(i);
                if (stack == null || stack.length == 0) return false;
                if (stack[0] != 0) continue;
            }
            // Legacy inputs may have an empty stack. Native inputs and P2SH-wrapped
            // witness programs need the corresponding stack to be relayed.
            if (script.length == 0) return false;
            int offset = (script[0] & 0xff) == script.length - 1 ? 1 : 0;
            int size = script.length - offset - 2;
            if ((size == 20 || size == 32) && script[offset] == 0 && script[offset + 1] == size) return false;
        }
        return true;
    }

    public int getOptimalEncodingMessageSize() {
        if (optimalEncodingMessageSize != 0) {
            return optimalEncodingMessageSize;
        }
        optimalEncodingMessageSize = getMessageSize();
        return optimalEncodingMessageSize;
    }

    /**
     * A coinbase transaction is one that creates a new coin. They are the first transaction in
     * each block and their
     * value is determined by a formula that all implementations of Bitcoin share. In 2011 the
     * value of a coinbase
     * transaction is 50 coins, but in future it will be less. A coinbase transaction is defined
     * not only by its
     * position in a block but by the data in the inputs.
     */
    public boolean isCoinBase() {
        return ins.size() == 1 && ins.get(0).isCoinBase();
    }

    /**
     * A transaction is mature if it is either a building coinbase tx that is as deep or deeper
     * than the required coinbase depth, or a non-coinbase tx.
     */
    public boolean isMature() {
        if (!isCoinBase()) {
            return true;
        }
        if (blockNo == TX_UNCONFIRMED) {
            return false;
        }
        return BlockChain.getInstance().lastBlock.getBlockNo() - blockNo + 1 >= BitherjSettings
                .spendableCoinbaseDepth;
    }

    /**
     * Removes all the inputs from this transaction.
     * Note that this also invalidates the length attribute
     */
    public void clearInputs() {
        for (In input : ins) {
            input.setTx(null);
        }
        ins.clear();
        // You wanted to reserialize, right?
        this.length = this.bitcoinSerialize().length;
    }

    /**
     * Adds an input to this transaction that imports value from the given output. Note that this
     * input is NOT
     * complete and after every input is added with addInput() and every output is added with
     * addOutput(),
     * signInputs() must be called to finalize the transaction and finish the inputs off.
     * Otherwise it won't be
     * accepted by the network. Returns the newly created input.
     */
    public In addInput(Out from) {
        return addInput(new In(this, from));
    }

    /**
     * Adds an input directly, with no checking that it's valid. Returns the new input.
     */
    public In addInput(In input) {
        input.setTx(this);
        input.setInSn(this.getIns().size());
        ins.add(input);
        adjustLength(ins.size(), input.length);
        return input;
    }

    /**
     * Adds a new and fully signed input for the given parameters. Note that this method is
     * <b>not</b> thread safe
     * and requires external synchronization. Please refer to general documentation on Bitcoin
     * scripting and contracts
     * to understand the values of sigHash and anyoneCanPay: otherwise you can use the other form
     * of this method
     * that sets them to typical defaults.
     *
     * @throws net.bither.bitherj.exception.ScriptException if the scriptPubKey is not a pay to address or pay to pubkey script.
     */
    public In addSignedInput(Out prevOut, Script scriptPubKey, ECKey sigKey,
                             TransactionSignature.SigHash sigHash, boolean anyoneCanPay) throws
            ScriptException {
        In input = new In(this, new byte[]{}, prevOut);
        addInput(input);
        byte[] hash = hashForSignature(ins.size() - 1, scriptPubKey, sigHash, anyoneCanPay);
        ECKey.ECDSASignature ecSig = sigKey.sign(hash);
        TransactionSignature txSig = new TransactionSignature(ecSig, sigHash, anyoneCanPay);
        if (scriptPubKey.isSentToRawPubKey()) {
            input.setInSignature(ScriptBuilder.createInputScript(txSig).getProgram());
        } else if (scriptPubKey.isSentToAddress()) {
            input.setInSignature(ScriptBuilder.createInputScript(txSig, sigKey).getProgram());
        } else {
            throw new ScriptException("Don't know how to sign for this kind of scriptPubKey: " +
                    scriptPubKey);
        }
        return input;
    }

    /**
     * Same as {@link #addSignedInput(net.bither.bitherj.core.Out, net.bither.bitherj.script.Script, net.bither.bitherj.crypto.ECKey, net.bither.bitherj.crypto.TransactionSignature.SigHash, boolean)}
     * but defaults to {@link net.bither.bitherj.crypto.TransactionSignature.SigHash#ALL} and
     * "false" for the anyoneCanPay flag. This is normally what you want.
     */
    public In addSignedInput(Out prevOut, Script scriptPubKey,
                             ECKey sigKey) throws ScriptException {
        return addSignedInput(prevOut, scriptPubKey, sigKey, TransactionSignature.SigHash.ALL,
                false);
    }

    /**
     * Removes all the inputs from this transaction.
     * Note that this also invalidates the length attribute
     */
    public void clearOutputs() {
        for (Out output : outs) {
            output.setTx(null);
        }
        outs.clear();
        // You wanted to reserialize, right?
        this.length = this.bitcoinSerialize().length;
    }

    /**
     * Adds the given output to this transaction. The output must be completely initialized.
     * Returns the given output.
     */
    public Out addOutput(Out to) {
        to.setTx(this);
        to.setOutSn(this.outs.size());
        outs.add(to);
        adjustLength(outs.size(), to.length);
        return to;
    }

    /**
     * Creates an output based on the given address and value, adds it to this transaction,
     * and returns the new output.
     */
    public Out addOutput(long value, String address) {
        return addOutput(new Out(this, value, address));
    }

    /**
     * Creates an output that pays to the given pubkey directly (no address) with the given
     * value, adds it to this
     * transaction, and returns the new output.
     */
    public Out addOutput(long value, ECKey pubkey) {
        return addOutput(new Out(this, value, pubkey));
    }

    /**
     * Creates an output that pays to the given script. The address and key forms are
     * specialisations of this method,
     * you won't normally need to use it unless you're doing unusual things.
     */
    public Out addOutput(long value, Script script) {
        return addOutput(new Out(this, value, script.getProgram()));
    }

    /**
     * Once a transaction has some inputs and outputs added, the signatures in the inputs can be
     * calculated. The
     * signature is over the transaction itself, to prove the redeemer actually created that
     * transaction,
     * so we have to do this step last.<p>
     * <p/>
     * This method is similar to SignatureHash in script.cpp
     *
     * @param hashType This should always be set to SigHash.ALL currently. Other types are unused.
     * @param address  A wallet is required to fetch the keys needed for signing.
     */
    public synchronized void signInputs(TransactionSignature.SigHash hashType,
                                        Address address) throws ScriptException {
        signInputs(hashType, address, null);
    }


    public synchronized void signInputs(TransactionSignature.SigHash hashType, Address address,
                                        CharSequence password) throws ScriptException {
        checkState(ins.size() > 0);
        checkState(outs.size() > 0);

        // I don't currently have an easy way to test other modes work,
        // as the official client does not use them.
        checkArgument(hashType == TransactionSignature.SigHash.ALL,
                "Only SIGHASH_ALL is currently supported");

        // The transaction is signed with the input scripts empty except for the input we are
        // signing. In the case
        // where addInput has been used to set up a new transaction, they are already all empty.
        // The input being signed
        // has to have the connected OUTPUT program in it when the hash is calculated!
        //
        // Note that each input may be claiming an output sent to a different key. So we have to
        // look at the outputs
        // to figure out which key to sign with.

        TransactionSignature[] signatures = new TransactionSignature[ins.size()];
        ECKey[] signingKeys = new ECKey[ins.size()];
        for (int i = 0;
             i < ins.size();
             i++) {
            In input = ins.get(i);
            // We don't have the connected output, we assume it was signed already and move on
            // todo:
//            if (input.getOutpoint().getConnectedOutput() == null) {
//                log.warn("Missing connected output, assuming input {} is already signed.", i);
//                continue;
//            }
            try {
                // We assume if its already signed, its hopefully got a SIGHASH type that will
                // not invalidate when
                // we sign missing pieces (to check this would require either assuming any
                // signatures are signing
                // standard output types or a way to get processed signatures out of script
                // execution)
                // todo:
//                input.getScriptSig().correctlySpends(this, i,
//  input.getOutpoint().getConnectedOutput().getScriptPubKey(), true);
                log.warn("Input {} already correctly spends output, " +
                        "" + "assuming SIGHASH type used will be safe and skipping signing.", i);
                // all need to sign
//                continue;
            } catch (ScriptException e) {
                // Expected.
            }
            if (input.getInSignature() == null || input.getInSignature().length != 0) {
                log.warn("Re-signing an already signed transaction! Be sure this is what you " +
                        "want" + ".");
            }
            // Find the signing key we'll need to use.
            ECKey key = PrivateKeyUtil.getECKeyFromSingleString(address.getFullEncryptPrivKey(),
                    password);//input.getOutpoint().getConnectedKey(address);
            // This assert should never fire. If it does, it means the wallet is inconsistent.
            checkNotNull(key, "Transaction exists in wallet that we cannot redeem: %s",
                    input.getPrevTxHash());
            // Keep the key around for the script creation step below.
            signingKeys[i] = key;
            KeyParameter assKey = key.getKeyCrypter().deriveKey(password);
            // The anyoneCanPay feature isn't used at the moment.
            boolean anyoneCanPay = false;
            byte[] connectedPubKeyScript = input.getPrevOutScript();//input.getOutpoint()
            // .getConnectedPubKeyScript();
            if (key.hasPrivKey() || key.isEncrypted()) {
                signatures[i] = calculateSignature(i, key, assKey, connectedPubKeyScript,
                        hashType, anyoneCanPay);
            } else {
                // Create a dummy signature to ensure the transaction is of the correct size when
                // we try to ensure
                // the right fee-per-kb is attached. If the wallet doesn't have the privkey,
                // the user is assumed to
                // be doing something special and that they will replace the dummy signature with
                // a real one later.
                signatures[i] = TransactionSignature.dummy();
            }
        }

        // Now we have calculated each signature, go through and create the scripts. Reminder:
        // the script consists:
        // 1) For pay-to-address outputs: a signature (over a hash of the simplified transaction)
        // and the complete
        //    public key needed to sign for the connected output. The output script checks the
        // provided pubkey hashes
        //    to the address and then checks the signature.
        // 2) For pay-to-key outputs: just a signature.
        for (int i = 0;
             i < ins.size();
             i++) {
            if (signatures[i] == null) {
                continue;
            }
            In input = ins.get(i);
//            final TransactionOutput connectedOutput = input.getOutpoint().getConnectedOutput();
//            checkNotNull(connectedOutput);  // Quiet static analysis: is never null here but
//            cannot be statically proven
            Script scriptPubKey = new Script(input.getPrevOutScript()); //connectedOutput
            // .getScriptPubKey();
            if (scriptPubKey.isSentToAddress()) {
                input.setInSignature(ScriptBuilder.createInputScript(signatures[i],
                        signingKeys[i]).getProgram());
            } else if (scriptPubKey.isSentToRawPubKey()) {
                input.setInSignature(ScriptBuilder.createInputScript(signatures[i]).getProgram());
            } else {
                // Should be unreachable - if we don't recognize the type of script we're trying
                // to sign for, we should
                // have failed above when fetching the key to sign with.
                throw new RuntimeException("Do not understand script type: " + scriptPubKey);
            }
        }
        for (ECKey key : signingKeys) {
            if (key != null) {
                key.clearPrivateKey();
            }
        }

        // Every input is now complete.
    }

    public synchronized void signInputs(TransactionSignature.SigHash hashType, HashMap<String, Address> addressMap,
                                        CharSequence password) throws ScriptException {
        checkState(ins.size() > 0);
        checkState(outs.size() > 0);

        // I don't currently have an easy way to test other modes work,
        // as the official client does not use them.
        checkArgument(hashType == TransactionSignature.SigHash.ALL,
                "Only SIGHASH_ALL is currently supported");

        // The transaction is signed with the input scripts empty except for the input we are
        // signing. In the case
        // where addInput has been used to set up a new transaction, they are already all empty.
        // The input being signed
        // has to have the connected OUTPUT program in it when the hash is calculated!
        //
        // Note that each input may be claiming an output sent to a different key. So we have to
        // look at the outputs
        // to figure out which key to sign with.

        TransactionSignature[] signatures = new TransactionSignature[ins.size()];
        ECKey[] signingKeys = new ECKey[ins.size()];
        for (int i = 0; i < ins.size(); i++) {
            In input = ins.get(i);
            // We don't have the connected output, we assume it was signed already and move on
            // todo:
//            if (input.getOutpoint().getConnectedOutput() == null) {
//                log.warn("Missing connected output, assuming input {} is already signed.", i);
//                continue;
//            }
            try {
                // We assume if its already signed, its hopefully got a SIGHASH type that will
                // not invalidate when
                // we sign missing pieces (to check this would require either assuming any
                // signatures are signing
                // standard output types or a way to get processed signatures out of script
                // execution)
                // todo:
//                input.getScriptSig().correctlySpends(this, i,
//  input.getOutpoint().getConnectedOutput().getScriptPubKey(), true);
                log.warn("Input {} already correctly spends output, " +
                        "" + "assuming SIGHASH type used will be safe and skipping signing.", i);
                // all need to sign
//                continue;
            } catch (ScriptException e) {
                // Expected.
            }
            if (input.getInSignature() == null || input.getInSignature().length != 0) {
                log.warn("Re-signing an already signed transaction! Be sure this is what you " +
                        "want" + ".");
            }
            // Find the signing key we'll need to use.
            Script pubKeyScript = new Script(input.getPrevOutScript());
            ECKey key = PrivateKeyUtil.getECKeyFromSingleString(addressMap.get(pubKeyScript.getToAddress()).getFullEncryptPrivKey(), password);
            //input.getOutpoint().getConnectedKey(address);
            // This assert should never fire. If it does, it means the wallet is inconsistent.
            checkNotNull(key, "Transaction exists in wallet that we cannot redeem: %s",
                    input.getPrevTxHash());
            // Keep the key around for the script creation step below.
            signingKeys[i] = key;
            KeyParameter assKey = key.getKeyCrypter().deriveKey(password);
            // The anyoneCanPay feature isn't used at the moment.
            boolean anyoneCanPay = false;
            byte[] connectedPubKeyScript = input.getPrevOutScript();//input.getOutpoint()
            // .getConnectedPubKeyScript();
            if (key.hasPrivKey() || key.isEncrypted()) {
                signatures[i] = calculateSignature(i, key, assKey, connectedPubKeyScript,
                        hashType, anyoneCanPay);
            } else {
                // Create a dummy signature to ensure the transaction is of the correct size when
                // we try to ensure
                // the right fee-per-kb is attached. If the wallet doesn't have the privkey,
                // the user is assumed to
                // be doing something special and that they will replace the dummy signature with
                // a real one later.
                signatures[i] = TransactionSignature.dummy();
            }
        }

        // Now we have calculated each signature, go through and create the scripts. Reminder:
        // the script consists:
        // 1) For pay-to-address outputs: a signature (over a hash of the simplified transaction)
        // and the complete
        //    public key needed to sign for the connected output. The output script checks the
        // provided pubkey hashes
        //    to the address and then checks the signature.
        // 2) For pay-to-key outputs: just a signature.
        for (int i = 0; i < ins.size(); i++) {
            if (signatures[i] == null) {
                continue;
            }
            In input = ins.get(i);
//            final TransactionOutput connectedOutput = input.getOutpoint().getConnectedOutput();
//            checkNotNull(connectedOutput);  // Quiet static analysis: is never null here but
//            cannot be statically proven
            Script scriptPubKey = new Script(input.getPrevOutScript()); //connectedOutput
            // .getScriptPubKey();
            if (scriptPubKey.isSentToAddress()) {
                input.setInSignature(ScriptBuilder.createInputScript(signatures[i],
                        signingKeys[i]).getProgram());
            } else if (scriptPubKey.isSentToRawPubKey()) {
                input.setInSignature(ScriptBuilder.createInputScript(signatures[i]).getProgram());
            } else {
                // Should be unreachable - if we don't recognize the type of script we're trying
                // to sign for, we should
                // have failed above when fetching the key to sign with.
                throw new RuntimeException("Do not understand script type: " + scriptPubKey);
            }
        }
        for (ECKey key : signingKeys) {
            if (key != null) {
                key.clearPrivateKey();
            }
        }

        // Every input is now complete.
    }

    /**
     * Calculates a signature that is valid for being inserted into the input at the given
     * position. This is simply
     * a wrapper around calling {@link net.bither.bitherj.core.Tx#hashForSignature(int, byte[],
     * net.bither.bitherj.crypto.TransactionSignature.SigHash, boolean)}
     * followed by {@link net.bither.bitherj.crypto.ECKey#sign(byte[], org.spongycastle.crypto.params.KeyParameter)} and
     * then returning
     * a new {@link net.bither.bitherj.crypto.TransactionSignature}.
     *
     * @param inputIndex            Which input to calculate the signature for, as an index.
     * @param key                   The private key used to calculate the signature.
     * @param aesKey                If not null, this will be used to decrypt the key.
     * @param connectedPubKeyScript Byte-exact contents of the scriptPubKey that is being
     *                              satisified.
     * @param hashType              Signing mode, see the enum for documentation.
     * @param anyoneCanPay          Signing mode, see the SigHash enum for documentation.
     * @return A newly calculated signature object that wraps the r, s and sighash components.
     */
    public synchronized TransactionSignature calculateSignature(int inputIndex, ECKey key,
                                                                @Nullable KeyParameter aesKey,
                                                                byte[] connectedPubKeyScript,
                                                                TransactionSignature.SigHash
                                                                        hashType,
                                                                boolean anyoneCanPay) {
        byte[] hash = hashForSignature(inputIndex, connectedPubKeyScript, hashType, anyoneCanPay);
        return new TransactionSignature(key.sign(hash, aesKey), hashType, anyoneCanPay);
    }

    /**
     * Calculates a signature that is valid for being inserted into the input at the given
     * position. This is simply
     * a wrapper around calling {@link net.bither.bitherj.core.Tx#hashForSignature(int, byte[],
     * net.bither.bitherj.crypto.TransactionSignature.SigHash, boolean)}
     * followed by {@link net.bither.bitherj.crypto.ECKey#sign(byte[])} and then returning a new {@link net.bither.bitherj.crypto.TransactionSignature}.
     *
     * @param inputIndex            Which input to calculate the signature for, as an index.
     * @param key                   The private key used to calculate the signature.
     * @param connectedPubKeyScript The scriptPubKey that is being satisified.
     * @param hashType              Signing mode, see the enum for documentation.
     * @param anyoneCanPay          Signing mode, see the SigHash enum for documentation.
     * @return A newly calculated signature object that wraps the r, s and sighash components.
     */
    public synchronized TransactionSignature calculateSignature(int inputIndex, ECKey key,
                                                                Script connectedPubKeyScript,
                                                                TransactionSignature.SigHash
                                                                        hashType,
                                                                boolean anyoneCanPay) {
        byte[] hash = hashForSignature(inputIndex, connectedPubKeyScript.getProgram(), hashType,
                anyoneCanPay);
        return new TransactionSignature(key.sign(hash), hashType, anyoneCanPay);
    }

    /**
     * <p>Calculates a signature hash, that is, a hash of a simplified form of the transaction.
     * How exactly the transaction
     * is simplified is specified by the type and anyoneCanPay parameters.</p>
     * <p/>
     * <p>You don't normally ever need to call this yourself. It will become more useful in
     * future as the contracts
     * features of Bitcoin are developed.</p>
     *
     * @param inputIndex      input the signature is being calculated for. Tx signatures are
     *                        always relative to an input.
     * @param connectedScript the bytes that should be in the given input during signing.
     * @param type            Should be SigHash.ALL
     * @param anyoneCanPay    should be false.
     */
    public synchronized byte[] hashForSignature(int inputIndex, byte[] connectedScript,
                                                TransactionSignature.SigHash type,
                                                boolean anyoneCanPay) {
        byte sigHashType = (byte) TransactionSignature.calcSigHashValue(type, anyoneCanPay);
        return hashForSignature(inputIndex, connectedScript, sigHashType);
    }

    /**
     * <p>Calculates a signature hash, that is, a hash of a simplified form of the transaction.
     * How exactly the transaction
     * is simplified is specified by the type and anyoneCanPay parameters.</p>
     * <p/>
     * <p>You don't normally ever need to call this yourself. It will become more useful in
     * future as the contracts
     * features of Bitcoin are developed.</p>
     *
     * @param inputIndex      input the signature is being calculated for. Tx signatures are
     *                        always relative to an input.
     * @param connectedScript the script that should be in the given input during signing.
     * @param type            Should be SigHash.ALL
     * @param anyoneCanPay    should be false.
     */
    public synchronized byte[] hashForSignature(int inputIndex, Script connectedScript,
                                                TransactionSignature.SigHash type,
                                                boolean anyoneCanPay) {
        int sigHash = TransactionSignature.calcSigHashValue(type, anyoneCanPay);
        return hashForSignature(inputIndex, connectedScript.getProgram(), (byte) sigHash);
    }

    /**
     * This is required for signatures which use a sigHashType which cannot be represented using
     * SigHash and anyoneCanPay
     * See transaction c99c49da4c38af669dea436d3e73780dfdb6c1ecf9958baa52960e8baee30e73,
     * which has sigHashType 0
     */
    public synchronized byte[] hashForSignature(int inputIndex, byte[] connectedScript,
                                                byte sigHashType) {
        // The SIGHASH flags are used in the design of contracts, please see this page for a
        // further understanding of
        // the purposes of the code in this method:
        //
        //   https://en.bitcoin.it/wiki/Contracts

        try {
            // Store all the input scripts and clear them in preparation for signing. If we're
            // signing a fresh
            // transaction that step isn't very helpful, but it doesn't add much cost relative to
            // the actual
            // EC math so we'll do it anyway.
            //
            // Also store the input sequence numbers in case we are clearing them with SigHash
            // .NONE/SINGLE
            byte[][] inputScripts = new byte[this.getIns().size()][];
            long[] inputSequenceNumbers = new long[this.getIns().size()];
            for (int i = 0;
                 i < this.getIns().size();
                 i++) {
                inputScripts[i] = this.getIns().get(i).getInSignature();
                inputSequenceNumbers[i] = this.getIns().get(i).getInSequence();
                this.getIns().get(i).setInSignature(new byte[0]);
            }

            // This step has no purpose beyond being synchronized with the reference clients bugs
            // . OP_CODESEPARATOR
            // is a legacy holdover from a previous, broken design of executing scripts that
            // shipped in Bitcoin 0.1.
            // It was seriously flawed and would have let anyone take anyone elses money. Later
            // versions switched to
            // the design we use today where scripts are executed independently but share a stack
            // . This left the
            // OP_CODESEPARATOR instruction having no purpose as it was only meant to be used
            // internally, not actually
            // ever put into scripts. Deleting OP_CODESEPARATOR is a step that should never be
            // required but if we don't
            // do it, we could split off the main chain.
            connectedScript = Script.removeAllInstancesOfOp(connectedScript,
                    ScriptOpCodes.OP_CODESEPARATOR);

            // Set the input to the script of its output. Satoshi does this but the step has no
            // obvious purpose as
            // the signature covers the hash of the prevout transaction which obviously includes
            // the output script
            // already. Perhaps it felt safer to him in some way, or is another leftover from how
            // the code was written.
            In input = this.getIns().get(inputIndex);
            input.setInSignature(connectedScript);

            List<Out> outputs = this.getOuts();
            if ((sigHashType & 0x1f) == (TransactionSignature.SigHash.NONE.ordinal() + 1)) {
                // SIGHASH_NONE means no outputs are signed at all - the signature is effectively
                // for a "blank cheque".
                this.outs = new ArrayList<Out>(0);
                // The signature isn't broken by new versions of the transaction issued by other
                // parties.
                for (int i = 0;
                     i < this.getIns().size();
                     i++)
                    if (i != inputIndex) {
                        this.getIns().get(i).setInSequence(0);
                    }
            } else if ((sigHashType & 0x1f) == (TransactionSignature.SigHash.SINGLE.ordinal() +
                    1)) {
                // SIGHASH_SINGLE means only sign the output at the same index as the input (ie,
                // my output).
                if (inputIndex >= this.getOuts().size()) {
                    // The input index is beyond the number of outputs,
                    // it's a buggy signature made by a broken
                    // Bitcoin implementation. The reference client also contains a bug in
                    // handling this case:
                    // any transaction output that is signed in this case will result in both the
                    // signed output
                    // and any future outputs to this public key being steal-able by anyone who has
                    // the resulting signature and the public key (both of which are part of the
                    // signed tx input).
                    // Put the transaction back to how we found it.
                    //
                    // TODO: Only allow this to happen if we are checking a signature,
                    // not signing a transactions
                    for (int i = 0;
                         i < this.getIns().size();
                         i++) {
                        this.getIns().get(i).setInSignature(inputScripts[i]);
                        this.getIns().get(i).setInSequence(inputSequenceNumbers[i]);
                    }
                    this.outs = outputs;
                    // Satoshis bug is that SignatureHash was supposed to return a hash and on
                    // this codepath it
                    // actually returns the constant "1" to indicate an error,
                    // which is never checked for. Oops.
                    return Utils.hexStringToByteArray
                            ("0100000000000000000000000000000000000000000000000000000000000000");
                }
                // In SIGHASH_SINGLE the outputs after the matching input index are deleted,
                // and the outputs before
                // that position are "nulled out". Unintuitively,
                // the value in a "null" transaction is set to -1.
                this.outs = new ArrayList<Out>(this.getOuts().subList(0, inputIndex + 1));
                for (int i = 0;
                     i < inputIndex;
                     i++)
                    this.getOuts().set(i, new Out(this, -1, new byte[]{}));
                // The signature isn't broken by new versions of the transaction issued by other
                // parties.
                for (int i = 0;
                     i < this.getIns().size();
                     i++)
                    if (i != inputIndex) {
                        this.getIns().get(i).setInSequence(0);
                    }
            }

            List<In> inputs = this.getIns();
            if ((sigHashType & TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) ==
                    TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) {
                // SIGHASH_ANYONECANPAY means the signature in the input is not broken by
                // changes/additions/removals
                // of other inputs. For example, this is useful for building assurance contracts.
                this.ins = new ArrayList<In>();
                this.getIns().add(input);
            }

            ByteArrayOutputStream bos = new UnsafeByteArrayOutputStream(length == UNKNOWN_LENGTH
                    ? 256 : length + 4);
            // Legacy inputs in mixed transactions always sign the serialization without witnesses.
            bitcoinSerializeToStream(bos, false);
            // Zero-extend the signature byte so ANYONECANPAY cannot sign-extend into the upper bytes.
            uint32ToByteStreamLE(sigHashType & 0xff, bos);
            // Note that this is NOT reversed to ensure it will be signed correctly. If it were
            // to be printed out
            // however then we would expect that it is IS reversed.
            byte[] hash = doubleDigest(bos.toByteArray());
            bos.close();

            // Put the transaction back to how we found it.
            this.ins = inputs;
            for (int i = 0;
                 i < inputs.size();
                 i++) {
                inputs.get(i).setInSignature(inputScripts[i]);
                inputs.get(i).setInSequence(inputSequenceNumbers[i]);
            }
            this.outs = outputs;
            return hash;
        } catch (IOException e) {
            throw new RuntimeException(e);  // Cannot happen.
        }
    }

    public synchronized byte[] hashForSignatureForBCD(int inputIndex, byte[] connectedScript,
                                                      TransactionSignature.SigHash type,boolean anyoneCanPay) {
        // The SIGHASH flags are used in the design of contracts, please see this page for a
        // further understanding of
        // the purposes of the code in this method:
        //
        //   https://en.bitcoin.it/wiki/Contracts
        int sigHashType = TransactionSignature.calcSigHashValue(type, anyoneCanPay);
        try {
            // Store all the input scripts and clear them in preparation for signing. If we're
            // signing a fresh
            // transaction that step isn't very helpful, but it doesn't add much cost relative to
            // the actual
            // EC math so we'll do it anyway.
            //
            // Also store the input sequence numbers in case we are clearing them with SigHash
            // .NONE/SINGLE
            byte[][] inputScripts = new byte[this.getIns().size()][];
            long[] inputSequenceNumbers = new long[this.getIns().size()];
            for (int i = 0;
                 i < this.getIns().size();
                 i++) {
                inputScripts[i] = this.getIns().get(i).getInSignature();
                inputSequenceNumbers[i] = this.getIns().get(i).getInSequence();
                this.getIns().get(i).setInSignature(new byte[0]);
            }

            // This step has no purpose beyond being synchronized with the reference clients bugs
            // . OP_CODESEPARATOR
            // is a legacy holdover from a previous, broken design of executing scripts that
            // shipped in Bitcoin 0.1.
            // It was seriously flawed and would have let anyone take anyone elses money. Later
            // versions switched to
            // the design we use today where scripts are executed independently but share a stack
            // . This left the
            // OP_CODESEPARATOR instruction having no purpose as it was only meant to be used
            // internally, not actually
            // ever put into scripts. Deleting OP_CODESEPARATOR is a step that should never be
            // required but if we don't
            // do it, we could split off the main chain.
            connectedScript = Script.removeAllInstancesOfOp(connectedScript,
                    ScriptOpCodes.OP_CODESEPARATOR);

            // Set the input to the script of its output. Satoshi does this but the step has no
            // obvious purpose as
            // the signature covers the hash of the prevout transaction which obviously includes
            // the output script
            // already. Perhaps it felt safer to him in some way, or is another leftover from how
            // the code was written.
            In input = this.getIns().get(inputIndex);
            input.setInSignature(connectedScript);

            List<Out> outputs = this.getOuts();
            if ((sigHashType & 0x1f) == (TransactionSignature.SigHash.NONE.ordinal() + 1)) {
                // SIGHASH_NONE means no outputs are signed at all - the signature is effectively
                // for a "blank cheque".
                this.outs = new ArrayList<Out>(0);
                // The signature isn't broken by new versions of the transaction issued by other
                // parties.
                for (int i = 0;
                     i < this.getIns().size();
                     i++)
                    if (i != inputIndex) {
                        this.getIns().get(i).setInSequence(0);
                    }
            } else if ((sigHashType & 0x1f) == (TransactionSignature.SigHash.SINGLE.ordinal() +
                    1)) {
                // SIGHASH_SINGLE means only sign the output at the same index as the input (ie,
                // my output).
                if (inputIndex >= this.getOuts().size()) {
                    // The input index is beyond the number of outputs,
                    // it's a buggy signature made by a broken
                    // Bitcoin implementation. The reference client also contains a bug in
                    // handling this case:
                    // any transaction output that is signed in this case will result in both the
                    // signed output
                    // and any future outputs to this public key being steal-able by anyone who has
                    // the resulting signature and the public key (both of which are part of the
                    // signed tx input).
                    // Put the transaction back to how we found it.
                    //
                    // TODO: Only allow this to happen if we are checking a signature,
                    // not signing a transactions
                    for (int i = 0;
                         i < this.getIns().size();
                         i++) {
                        this.getIns().get(i).setInSignature(inputScripts[i]);
                        this.getIns().get(i).setInSequence(inputSequenceNumbers[i]);
                    }
                    this.outs = outputs;
                    // Satoshis bug is that SignatureHash was supposed to return a hash and on
                    // this codepath it
                    // actually returns the constant "1" to indicate an error,
                    // which is never checked for. Oops.
                    return Utils.hexStringToByteArray
                            ("0100000000000000000000000000000000000000000000000000000000000000");
                }
                // In SIGHASH_SINGLE the outputs after the matching input index are deleted,
                // and the outputs before
                // that position are "nulled out". Unintuitively,
                // the value in a "null" transaction is set to -1.
                this.outs = new ArrayList<Out>(this.getOuts().subList(0, inputIndex + 1));
                for (int i = 0;
                     i < inputIndex;
                     i++)
                    this.getOuts().set(i, new Out(this, -1, new byte[]{}));
                // The signature isn't broken by new versions of the transaction issued by other
                // parties.
                for (int i = 0;
                     i < this.getIns().size();
                     i++)
                    if (i != inputIndex) {
                        this.getIns().get(i).setInSequence(0);
                    }
            }

            List<In> inputs = this.getIns();
            if ((sigHashType & TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) ==
                    TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) {
                // SIGHASH_ANYONECANPAY means the signature in the input is not broken by
                // changes/additions/removals
                // of other inputs. For example, this is useful for building assurance contracts.
                this.ins = new ArrayList<In>();
                this.getIns().add(input);
            }

            ByteArrayOutputStream bos = new UnsafeByteArrayOutputStream(length == UNKNOWN_LENGTH
                    ? 256 + 64 : length + 4 + 64);
            bitcoinSerialize(bos,4);
            // We also have to write a hash type (sigHashType is actually an unsigned char)
            uint32ToByteStreamLE(0x000000ff & sigHashType, bos);
            // Note that this is NOT reversed to ensure it will be signed correctly. If it were
            // to be printed out
            // however then we would expect that it is IS reversed.
            byte[] hash = doubleDigest(bos.toByteArray());
            bos.close();

            // Put the transaction back to how we found it.
            this.ins = inputs;
            for (int i = 0;
                 i < inputs.size();
                 i++) {
                inputs.get(i).setInSignature(inputScripts[i]);
                inputs.get(i).setInSequence(inputSequenceNumbers[i]);
            }
            this.outs = outputs;
            System.out.println("SignatureWitnes:" + Utils.bytesToHexString(bos.toByteArray()));
            return hash;
        } catch (IOException e) {
            throw new RuntimeException(e);  // Cannot happen.
        }
    }


    public synchronized byte[] hashForSignatureForSBTC(int inputIndex, byte[] connectedScript,
                                                TransactionSignature.SigHash type,boolean anyoneCanPay) {
        // The SIGHASH flags are used in the design of contracts, please see this page for a
        // further understanding of
        // the purposes of the code in this method:
        //
        //   https://en.bitcoin.it/wiki/Contracts
        int sigHashType = TransactionSignature.calcSigHashValue(type, anyoneCanPay);
        try {
            // Store all the input scripts and clear them in preparation for signing. If we're
            // signing a fresh
            // transaction that step isn't very helpful, but it doesn't add much cost relative to
            // the actual
            // EC math so we'll do it anyway.
            //
            // Also store the input sequence numbers in case we are clearing them with SigHash
            // .NONE/SINGLE
            byte[][] inputScripts = new byte[this.getIns().size()][];
            long[] inputSequenceNumbers = new long[this.getIns().size()];
            for (int i = 0;
                 i < this.getIns().size();
                 i++) {
                inputScripts[i] = this.getIns().get(i).getInSignature();
                inputSequenceNumbers[i] = this.getIns().get(i).getInSequence();
                this.getIns().get(i).setInSignature(new byte[0]);
            }

            // This step has no purpose beyond being synchronized with the reference clients bugs
            // . OP_CODESEPARATOR
            // is a legacy holdover from a previous, broken design of executing scripts that
            // shipped in Bitcoin 0.1.
            // It was seriously flawed and would have let anyone take anyone elses money. Later
            // versions switched to
            // the design we use today where scripts are executed independently but share a stack
            // . This left the
            // OP_CODESEPARATOR instruction having no purpose as it was only meant to be used
            // internally, not actually
            // ever put into scripts. Deleting OP_CODESEPARATOR is a step that should never be
            // required but if we don't
            // do it, we could split off the main chain.
            connectedScript = Script.removeAllInstancesOfOp(connectedScript,
                    ScriptOpCodes.OP_CODESEPARATOR);

            // Set the input to the script of its output. Satoshi does this but the step has no
            // obvious purpose as
            // the signature covers the hash of the prevout transaction which obviously includes
            // the output script
            // already. Perhaps it felt safer to him in some way, or is another leftover from how
            // the code was written.
            In input = this.getIns().get(inputIndex);
            input.setInSignature(connectedScript);

            List<Out> outputs = this.getOuts();
            if ((sigHashType & 0x1f) == (TransactionSignature.SigHash.NONE.ordinal() + 1)) {
                // SIGHASH_NONE means no outputs are signed at all - the signature is effectively
                // for a "blank cheque".
                this.outs = new ArrayList<Out>(0);
                // The signature isn't broken by new versions of the transaction issued by other
                // parties.
                for (int i = 0;
                     i < this.getIns().size();
                     i++)
                    if (i != inputIndex) {
                        this.getIns().get(i).setInSequence(0);
                    }
            } else if ((sigHashType & 0x1f) == (TransactionSignature.SigHash.SINGLE.ordinal() +
                    1)) {
                // SIGHASH_SINGLE means only sign the output at the same index as the input (ie,
                // my output).
                if (inputIndex >= this.getOuts().size()) {
                    // The input index is beyond the number of outputs,
                    // it's a buggy signature made by a broken
                    // Bitcoin implementation. The reference client also contains a bug in
                    // handling this case:
                    // any transaction output that is signed in this case will result in both the
                    // signed output
                    // and any future outputs to this public key being steal-able by anyone who has
                    // the resulting signature and the public key (both of which are part of the
                    // signed tx input).
                    // Put the transaction back to how we found it.
                    //
                    // TODO: Only allow this to happen if we are checking a signature,
                    // not signing a transactions
                    for (int i = 0;
                         i < this.getIns().size();
                         i++) {
                        this.getIns().get(i).setInSignature(inputScripts[i]);
                        this.getIns().get(i).setInSequence(inputSequenceNumbers[i]);
                    }
                    this.outs = outputs;
                    // Satoshis bug is that SignatureHash was supposed to return a hash and on
                    // this codepath it
                    // actually returns the constant "1" to indicate an error,
                    // which is never checked for. Oops.
                    return Utils.hexStringToByteArray
                            ("0100000000000000000000000000000000000000000000000000000000000000");
                }
                // In SIGHASH_SINGLE the outputs after the matching input index are deleted,
                // and the outputs before
                // that position are "nulled out". Unintuitively,
                // the value in a "null" transaction is set to -1.
                this.outs = new ArrayList<Out>(this.getOuts().subList(0, inputIndex + 1));
                for (int i = 0;
                     i < inputIndex;
                     i++)
                    this.getOuts().set(i, new Out(this, -1, new byte[]{}));
                // The signature isn't broken by new versions of the transaction issued by other
                // parties.
                for (int i = 0;
                     i < this.getIns().size();
                     i++)
                    if (i != inputIndex) {
                        this.getIns().get(i).setInSequence(0);
                    }
            }

            List<In> inputs = this.getIns();
            if ((sigHashType & TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) ==
                    TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) {
                // SIGHASH_ANYONECANPAY means the signature in the input is not broken by
                // changes/additions/removals
                // of other inputs. For example, this is useful for building assurance contracts.
                this.ins = new ArrayList<In>();
                this.getIns().add(input);
            }

            ByteArrayOutputStream bos = new UnsafeByteArrayOutputStream(length == UNKNOWN_LENGTH
                    ? 256 : length + 4);
            bitcoinSerialize(bos);
            // We also have to write a hash type (sigHashType is actually an unsigned char)
            uint32ToByteStreamLE(0x000000ff & sigHashType, bos);
            bos.write(0xff & SplitCoin.SBTC.getUrlCode().length());
            bos.write(SplitCoin.SBTC.getUrlCode().getBytes());
            // Note that this is NOT reversed to ensure it will be signed correctly. If it were
            // to be printed out
            // however then we would expect that it is IS reversed.
            byte[] hash = doubleDigest(bos.toByteArray());
            bos.close();

            // Put the transaction back to how we found it.
            this.ins = inputs;
            for (int i = 0;
                 i < inputs.size();
                 i++) {
                inputs.get(i).setInSignature(inputScripts[i]);
                inputs.get(i).setInSequence(inputSequenceNumbers[i]);
            }
            this.outs = outputs;
            return hash;
        } catch (IOException e) {
            throw new RuntimeException(e);  // Cannot happen.
        }
    }

    public synchronized byte[] hashForSignatureWitness(int inputIndex, Script scriptCode,
                                                       BigInteger prevValue, TransactionSignature
                                                               .SigHash type, boolean
                                                               anyoneCanPay, SplitCoin splitCoin) {
        byte[] connectedScript = scriptCode.getProgram();
        return hashForSignatureWitness(inputIndex, connectedScript, prevValue, type, anyoneCanPay, splitCoin);
    }

    public synchronized byte[] hashForSignatureWitness(int inputIndex, byte[] connectedScript,
                                                       BigInteger prevValue,
                                                       TransactionSignature.SigHash type, boolean
                                                               anyoneCanPay, SplitCoin splitCoin) {
        int sigHashType = TransactionSignature.calcSigHashValue(type, anyoneCanPay);
        ByteArrayOutputStream bos = new UnsafeByteArrayOutputStream(length == UNKNOWN_LENGTH ?
                256 : length + 4);
        try {
            byte[] hashPrevouts = new byte[32];
            byte[] hashSequence = new byte[32];
            byte[] hashOutputs = new byte[32];
            anyoneCanPay = (sigHashType & TransactionSignature.SIGHASH_ANYONECANPAY_VALUE) ==
                    TransactionSignature.SIGHASH_ANYONECANPAY_VALUE;

            if (!anyoneCanPay) {
                ByteArrayOutputStream bosHashPrevouts = new UnsafeByteArrayOutputStream(256);
                for (int i = 0;
                     i < this.ins.size();
                     ++i) {
                    bosHashPrevouts.write(this.ins.get(i).getOutpoint().getTxHash());
                    uint32ToByteStreamLE(this.ins.get(i).getOutpoint().getOutSn(), bosHashPrevouts);
                }
                hashPrevouts = Sha256Hash.createDouble(bosHashPrevouts.toByteArray()).getBytes();
            }

            if (!anyoneCanPay && type != TransactionSignature.SigHash.SINGLE && type !=
                    TransactionSignature.SigHash.NONE) {
                ByteArrayOutputStream bosSequence = new UnsafeByteArrayOutputStream(256);
                for (int i = 0;
                     i < this.ins.size();
                     ++i) {
                    uint32ToByteStreamLE(this.ins.get(i).getInSequence(), bosSequence);
                }
                hashSequence = Sha256Hash.createDouble(bosSequence.toByteArray()).getBytes();
            }

            if (type != TransactionSignature.SigHash.SINGLE && type != TransactionSignature
                    .SigHash.NONE) {
                ByteArrayOutputStream bosHashOutputs = new UnsafeByteArrayOutputStream(256);
                for (int i = 0;
                     i < this.outs.size();
                     ++i) {
                    uint64ToByteStreamLE(BigInteger.valueOf(this.outs.get(i).getOutValue()),
                            bosHashOutputs);
                    bosHashOutputs.write(new VarInt(this.outs.get(i).getOutScript().length)
                            .encode());
                    bosHashOutputs.write(this.outs.get(i).getOutScript());
                }
                hashOutputs = Sha256Hash.createDouble(bosHashOutputs.toByteArray()).getBytes();
            } else if (type == TransactionSignature.SigHash.SINGLE && inputIndex < outs.size()) {
                ByteArrayOutputStream bosHashOutputs = new UnsafeByteArrayOutputStream(256);
                uint64ToByteStreamLE(BigInteger.valueOf(this.outs.get(inputIndex).getOutValue()),
                        bosHashOutputs);
                bosHashOutputs.write(new VarInt(this.outs.get(inputIndex).getOutScript().length)
                        .encode());
                bosHashOutputs.write(this.outs.get(inputIndex).getOutScript());
                hashOutputs = Sha256Hash.createDouble(bosHashOutputs.toByteArray()).getBytes();
            }
            if(splitCoin == SplitCoin.BCD) {
                uint32ToByteStreamLE(12, bos);
                if(getBlockHash() != null && getBlockHash().length > 0) {
                    bos.write(getBlockHash());
                }
            }else {
                uint32ToByteStreamLE(splitCoin == null ? txVer : 1, bos);
            }

            bos.write(hashPrevouts);
            bos.write(hashSequence);
            bos.write(ins.get(inputIndex).getOutpoint().getTxHash());
            uint32ToByteStreamLE(ins.get(inputIndex).getOutpoint().getOutSn(), bos);
            bos.write(new VarInt(connectedScript.length).encode());
            bos.write(connectedScript);
            uint64ToByteStreamLE(prevValue, bos);
            uint32ToByteStreamLE(ins.get(inputIndex).getInSequence(), bos);
            bos.write(hashOutputs);
            uint32ToByteStreamLE(splitCoin == null ? txLockTime : 0, bos);
            if(splitCoin != null && splitCoin.sigHashTypeAsBtgSame()) {
                uint32ToByteStreamLE(sigHashType,bos);
            }else {
                uint32ToByteStreamLE(0x000000ff & sigHashType, bos);
            }

        } catch (IOException e) {
            throw new RuntimeException(e);  // Cannot happen.
        }
        return Sha256Hash.createDouble(bos.toByteArray()).getBytes();
    }

    @Override
    protected void bitcoinSerializeToStream(OutputStream stream) throws IOException {
        bitcoinSerializeToStream(stream, isSigned && isSegwitAddress);
    }

    private void bitcoinSerializeToStream(OutputStream stream, boolean includeWitness) throws IOException {
        if (coin != Coin.BCD) {
            uint32ToByteStreamLE(txVer, stream);
        } else {
            uint32ToByteStreamLE(12, stream);
            if (getBlockHash() != null && getBlockHash().length > 0) {
                stream.write(getBlockHash());
            }
        }
        if (includeWitness) {
            stream.write(0);
            stream.write(1);
        }
        stream.write(new VarInt(ins.size()).encode());
        for (In in : ins)
            in.bitcoinSerialize(stream);
        stream.write(new VarInt(outs.size()).encode());
        for (Out out : outs)
            out.bitcoinSerialize(stream);
        if (includeWitness) {
            for (byte[] witness: witnesses) {
                stream.write(witness);
            }
        }
        uint32ToByteStreamLE(txLockTime, stream);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(getTxHash());
    }

    /**
     * Ensure object is fully parsed before invoking java serialization.  The backing byte array
     * is transient so if the object has parseLazy = true and hasn't invoked checkParse yet
     * then data will be lost during serialization.
     */
    private void writeObject(ObjectOutputStream out) throws IOException {
        out.defaultWriteObject();
    }

    /**
     * Gets the count of regular SigOps in this transactions
     */
    public int getSigOpCount() throws ScriptException {
        int sigOps = 0;
        for (In input : ins)
            sigOps += Script.getSigOpCount(input.getInSignature());
        for (Out output : outs)
            sigOps += Script.getSigOpCount(output.getOutScript());
        return sigOps;
    }

    /**
     * Checks the transaction contents for sanity, in ways that can be done in a standalone manner.
     * Does <b>not</b> perform all checks on a transaction such as whether the inputs are already
     * spent.
     *
     * @throws net.bither.bitherj.exception.VerificationException
     */
    public void verify() throws VerificationException {
        if (ins.size() == 0 || outs.size() == 0) {
            throw new VerificationException("Transaction had no inputs or no outputs.");
        }
        if (this.getMessageSize() > BlockMessage.MAX_BLOCK_SIZE) {
            throw new VerificationException("Transaction larger than MAX_BLOCK_SIZE");
        }

        long valueOut = 0;
        for (Out output : outs) {
            if (output.getOutValue() < 0) {
                throw new VerificationException("Transaction output negative");
            }
            valueOut = valueOut + output.getOutValue();
        }
        if (valueOut > BitherjSettings.MAX_MONEY) {
            throw new VerificationException("Total transaction output value greater than possible");
        }

        if (isCoinBase()) {
            if (ins.get(0).getInSignature().length < 2 || ins.get(0).getInSignature().length >
                    100) {
                throw new VerificationException("Coinbase script size out of range");
            }
        } else {
            for (In input : ins)
                if (input.isCoinBase()) {
                    throw new VerificationException("Coinbase input as input in non-coinbase " +
                            "transaction");
                }
        }
    }

    /**
     * <p>A transaction is time locked if at least one of its inputs is non-final and it has a
     * lock time</p>
     * <p/>
     * <p>To check if this transaction is final at a given height and time,
     * see {@link net.bither.bitherj.core.Tx#isFinal(int, long)}
     * </p>
     */
    public boolean isTimeLocked() {
        if (getTxLockTime() == 0) {
            return false;
        }
        for (In input : getIns())
            if (input.hasSequence()) {
                return true;
            }
        return false;
    }

    /**
     * <p>Returns true if this transaction is considered finalized and can be placed in a block.
     * Non-finalized
     * transactions won't be included by miners and can be replaced with newer versions using
     * sequence numbers.
     * This is useful in certain types of <a href="http://en.bitcoin
     * .it/wiki/Contracts">contracts</a>, such as
     * micropayment channels.</p>
     * <p/>
     * <p>Note that currently the replacement feature is disabled in the Satoshi client and will
     * need to be
     * re-activated before this functionality is useful.</p>
     */
    public boolean isFinal(int height, long blockTimeSeconds) {
        long time = getTxLockTime();
        if (time < (time < LOCKTIME_THRESHOLD ? height : blockTimeSeconds)) {
            return true;
        }
        if (!isTimeLocked()) {
            return true;
        }
        return false;
    }

//    public long feeForTx() {
//        long amount = 0;
//        for (In in : this.ins) {
//            Tx tx = AbstractDb.txProvider.getTxDetailByTxHash(in.getPrevTxHash());
//            int n = in.getPrevOutSn();
//            if (n > tx.outs.size()) {
//                return Integer.MAX_VALUE;
//            }
//            amount += tx.outs.get(n).getOutValue();
//        }
//
//        for (Out out : this.outs) {
//            amount -= out.getOutValue();
//        }
//        return amount;
//    }

    public long amountReceivedFrom(Address address) {
        long amount = 0;
        for (Out out : this.outs) {
            if (Utils.compareString(address.getAddress(), out.getOutAddress())) {
                amount += out.getOutValue();
            }
        }
        return amount;
    }

//    public long amountSentFrom(Address address) {
//        long amount = 0;
//        for (In in : this.ins) {
//            Tx tx = AbstractDb.txProvider.getTxDetailByTxHash(in.getPrevTxHash());
//            int n = in.getPrevOutSn();
//            for (Out out : tx.getOuts()) {
//                if (n == out.getOutSn() && Utils.compareString(address.getAddress(),
//                        out.getOutAddress())) {
//                    amount += tx.outs.get(n).getOutValue();
//                }
//            }
//        }
//        return amount;
//    }

//    public long amountSentTo(Address address) {
//        long amount = 0;
//        for (Out out : this.outs) {
//            if (Utils.compareString(address.getAddress(), out.getOutAddress())) {
//                amount += out.getOutValue();
//            }
//        }
//        return amount;
//    }

    public long deltaAmountFrom(Address address) {
        if (address instanceof HDAccount) {
            return deltaAmountFrom((HDAccount) address);
        }
        long receive = 0;
        boolean isReload = false;
        for (Out out : this.outs) {
            if (Utils.compareString(address.getAddress(), out.getOutAddress())) {
                receive += out.getOutValue();
            }
            if (out.getOutStatus().isReload()) {
                isReload = true;
            }
        }
        if (isReload) {
            return receive;
        } else {
            long sent = AbstractDb.txProvider.sentFromAddress(getTxHash(), address.getAddress());
            return receive - sent;
        }
    }

    public long deltaAmountFrom(HDAccount account) {
        long receive = 0;
        boolean isReload = false;
        HashSet<String> hashSet = account.getBelongAccountAddresses(getOutAddressList());
        for (Out out : this.outs) {
            if (hashSet.contains(out.getOutAddress())) {
                receive += out.getOutValue();
            }
            if (out.getOutStatus().isReload()) {
                isReload = true;
            }
        }
        if (isReload) {
            return receive;
        } else {
            long sent = AbstractDb.hdAccountAddressProvider.sentFromAccount(account.getHdSeedId(), getTxHash());
            return receive - sent;
        }
    }

    public List<String> getOutAddressList() {
        List<String> outAddressList = new ArrayList<String>();
        for (Out out : this.outs) {
            String outAddress = out.getOutAddress();
            if (!Utils.isEmpty(outAddress)) {
                outAddressList.add(outAddress);
            }

        }
        return outAddressList;
    }

    public List<String> getInAddresses() {
        List<String> addresses = new ArrayList<String>();
        for (In in : getIns()) {
            String address = in.getFromAddress();
            if (!Utils.isEmpty(address)) addresses.add(address);
        }
        return addresses;
    }

    public int getConfirmationCount() {
        Block tip = BlockChain.getInstance().getLastBlock();
        return tip == null ? 0 : Math.max(0, tip.getBlockNo() - getBlockNo() + 1);
    }

    public List<byte[]> getUnsignedInHashes() {
        List<byte[]> result = new ArrayList<byte[]>();
        TransactionSignature.SigHash sigHash = coin.getSigHash();
        switch (coin) {
            case BTC:
                for (In in : this.getIns()) {
                    byte sigHashType = (byte) TransactionSignature.calcSigHashValue(sigHash, false);
                    result.add(this.hashForSignature(in.getInSn(), in.getPrevOutScript(), sigHashType));
                }
                break;
            case SBTC:
                for (int i = 0; i < this.getIns().size(); i++) {
                    In in = getIns().get(i);
                    result.add(this.hashForSignatureForSBTC(i, in.getPrevOutScript(),
                            sigHash, false));
                }
                break;
            case BCD:
                for (int i = 0; i < this.getIns().size(); i++) {
                    In in = getIns().get(i);
                    result.add(this.hashForSignatureForBCD(in.getInSn(), in.getPrevOutScript(),
                            sigHash, false));
                }
                break;
            case BTP:
            case BTN:
            case BTF:
            case BTW:
            case BCC:
            case BTG:
                for (int i = 0; i < this.getIns().size(); i++) {
                    In in = getIns().get(i);
                    Out out = AbstractDb.txProvider.getTxPreOut(in.getPrevTxHash(), in.getPrevOutSn());
                    result.add(this.hashForSignatureWitness(i, in.getPrevOutScript(), BigInteger.valueOf(out.getOutValue()),
                            sigHash, false, coin.getSplitCoin()));
                }
                break;
        }
        return result;
    }

    public byte[] getSegwitUnsignedInHashes(byte[] redeemScript, In in) {
        Out out = AbstractDb.txProvider.getTxPreOut(in.getPrevTxHash(), in.getPrevOutSn());
        byte[] signHash = this.hashForSignatureWitness(in.getInSn(), redeemScript, BigInteger.valueOf(out.getOutValue()),
                TransactionSignature.SigHash.ALL, false, null);
        return signHash;
    }

    public byte[] getUnsignedInHashes(In in) {
        byte sigHashType = (byte) TransactionSignature.calcSigHashValue(TransactionSignature.SigHash.ALL, false);
        byte[] signHash = hashForSignature(in.getInSn(), in.getPrevOutScript(), sigHashType);
        return signHash;
    }

    public List<byte[]> getUnsignedInHashesForHDM(byte[] pubs) {
        List<byte[]> result = new ArrayList<byte[]>();
        for (In in : this.getIns()) {
            byte sigHashType = (byte) TransactionSignature.calcSigHashValue(TransactionSignature
                    .SigHash.ALL, false);
            result.add(this.hashForSignature(in.getInSn(), pubs, sigHashType));
        }
        return result;
    }

    public List<byte[]> getUnsignedInHashesForDesktpHDM(byte[] pubs, int index) {
        List<byte[]> result = new ArrayList<byte[]>();
        In in = this.getIns().get(index);
        byte sigHashType = (byte) TransactionSignature.calcSigHashValue(TransactionSignature
                .SigHash.ALL, false);
        result.add(this.hashForSignature(in.getInSn(), pubs, sigHashType));
        return result;
    }

    public void signWithSignatures(List<byte[]> signatures) {
//        ECKey key = new ECKey(null, pubKey);
        int i = 0;
        for (In in : this.getIns()) {
            in.setInSignature(signatures.get(i));
            i++;
//            Script scriptPubKey = new Script(in.getPrevOutScript()); //connectedOutput
//            // .getScriptPubKey();
//            if (scriptPubKey.isSentToAddress()) {
//                in.setInSignature(ScriptBuilder.createInputScript(signatures.get(i),
//                        key).getProgram());
//            } else if (scriptPubKey.isSentToRawPubKey()) {
//                in.setInSignature(ScriptBuilder.createInputScript(signatures.get(i)).getProgram
// ());
//            } else {
//                // Should be unreachable - if we don't recognize the type of script we're trying
//                // to sign for, we should
//                // have failed above when fetching the key to sign with.
//                throw new RuntimeException("Do not understand script type: " + scriptPubKey);
//            }

        }
        this.recalculateTxHash();
    }

    public void signWithSignatures(List<byte[]> signatures, List<byte[]> witnesses) {
        int i = 0;
        for (In in : this.getIns()) {
            in.setInSignature(signatures.get(i));
            i++;
        }
        this.recalculateTxHash();
    }

    public boolean isSigned() {
        boolean isSign = this.getIns().size() > 0;
        for (In in : this.getIns()) {
            isSign &= in.getInSignature() != null && in.getInSignature().length > 0;
        }
        return isSign;
    }

    @Deprecated
    public List<byte[]> getSignPubs(List<byte[]> pubKeys, byte[] params) {

        List<byte[]> pubs = new ArrayList<byte[]>();
        if (this.isSigned()) {
            try {
                In in = null;
                if (this.getIns().size() > 0) {
                    in = this.getIns().get(0);
                    Script scriptSig = new Script(in.getInSignature());

                    byte sigHashType = (byte) TransactionSignature.calcSigHashValue(TransactionSignature
                            .SigHash.ALL, false);
                    byte[] hash = hashForSignature(in.getInSn(), params, sigHashType);
                    List<byte[]> sigs = scriptSig.getSigs();
                    for (byte[] sig : sigs) {
                        byte[] pub = getSignPubs(hash, ECKey.ECDSASignature.decodeFromDER(sig), pubKeys);
                        if (pub != null) {
                            pubs.add(pub);
                        }

                    }

                }

            } catch (ScriptException ex) {
                ex.printStackTrace();

            } catch (Exception ex) {
                ex.printStackTrace();

            }

        }
        return pubs;
    }

    private byte[] getSignPubs(byte[] messageHash,
                               ECKey.ECDSASignature sig, List<byte[]> pubs) {

        for (int i = 0; i < 4; i++) {
            ECPoint point = ECKey.recoverECPointFromSignature(i, sig, messageHash);
            ECKey ecKeyCompress = new ECKey(null, point.getEncoded(true));
            ECKey ecKeyUnCompress = new ECKey(null, point.getEncoded(false));
            for (int j = 0; j < pubs.size(); j++) {
                if (Arrays.equals(ecKeyCompress.getPubKey(), pubs.get(j))) {
                    return ecKeyCompress.getPubKey();

                }
                if (Arrays.equals(ecKeyUnCompress.getPubKey(), pubs.get(j))) {
                    return ecKeyUnCompress.getPubKey();

                }
            }
        }
        return null;
    }


    public boolean verifySignatures() {
        if (!isSigned()) return false;
        if (isSegwitAddress && (witnesses == null || witnesses.size() != ins.size())) return false;
        try {
            for (In in : getIns()) {
                if (in.getPrevOutScript() == null || in.getPrevOutScript().length == 0) return false;
                Script scriptSig = new Script(in.getInSignature());
                Script prevScript = new Script(in.getPrevOutScript());
                byte[] witness = isSegwitAddress ? witnesses.get(in.getInSn()) : null;
                if (coin == Coin.BTC && prevScript.isPayToScriptHash() && scriptSig.isBTInP2SHAddress()) {
                    if (!verifySegwitWitness(in, witness)) return false;
                } else if (isSegwitAddress && (witness == null || witness.length != 1 || witness[0] != 0)) {
                    return false;
                }
                scriptSig.correctlySpends(this, in.getInSn(), prevScript, true);
            }
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    // BIP49 inputs have two short witness items, a SIGHASH_ALL signature and a compressed key.
    private boolean verifySegwitWitness(In in, byte[] witness) {
        if (witness == null || witness.length < 2 || witness[0] != 2) return false;
        int keyLengthOffset = 2 + (witness[1] & 0xff);
        if (witness.length != keyLengthOffset + 1 + 33 || witness[keyLengthOffset] != 33) return false;
        byte[] pubKey = Arrays.copyOfRange(witness, keyLengthOffset + 1, witness.length);
        if (!ECKey.isPubKeyCanonical(pubKey) ||
                !Arrays.equals(in.getInSignature(), HDAccountUtils.getRedeemScript(pubKey))) return false;

        TransactionSignature signature = TransactionSignature.decodeFromBitcoin(
                Arrays.copyOfRange(witness, 2, keyLengthOffset), true);
        if (signature.sighashFlags != TransactionSignature.calcSigHashValue(TransactionSignature.SigHash.ALL, false)) {
            return false;
        }
        byte[] hash = getSegwitUnsignedInHashes(new ECKey(null, pubKey).getRedeemScript(), in);
        return ECKey.verify(hash, signature, pubKey);
    }

    public boolean hasDustOut() {
        for (Out out : this.getOuts()) {
            if (out.getOutValue() < Tx.MIN_NONDUST_OUTPUT) {
                return true;
            }
        }
        return false;
    }

    public List<byte[]> getSplitCoinForkUnsignedInHashes(SplitCoin splitCoin) {
        List<byte[]> result = new ArrayList<byte[]>();
        for (int i = 0; i < this.getIns().size(); i++) {
            In in = getIns().get(i);
            if(splitCoin == SplitCoin.SBTC) {
                result.add(this.hashForSignatureForSBTC(i, in.getPrevOutScript(), splitCoin.getSigHash(), false));
            }else if(splitCoin == SplitCoin.BCD){
                result.add(this.hashForSignatureForBCD(i, in.getPrevOutScript(), splitCoin.getSigHash(), false));
            }else {
                Out out = AbstractDb.txProvider.getTxPreOut(in.getPrevTxHash(), in.getPrevOutSn());
                result.add(this.hashForSignatureWitness(i,
                        in.getPrevOutScript(), BigInteger.valueOf(out.getOutValue()),
                        splitCoin.getSigHash(), false, splitCoin));
            }

        }
        return result;
    }

    public List<byte[]> getUnsignedHashesForBcc(long[] prevOutValue) {
        List<byte[]> result = new ArrayList<byte[]>();
        for (int i = 0; i < this.getIns().size(); i++) {
            In in = this.getIns().get(i);
            byte[] sigHash = hashForSignatureWitness(i, in.getPrevOutScript(), BigInteger.valueOf(prevOutValue[i]), TransactionSignature
                    .SigHash.BCCFORK, false, SplitCoin.BCC);
            result.add(sigHash);
        }
        return result;
    }
}
