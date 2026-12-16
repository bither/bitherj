/**
 * Copyright 2011 Google Inc.
 * <p/>
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * <p/>
 * http://www.apache.org/licenses/LICENSE-2.0
 * <p/>
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.bither.bitherj.message;

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.core.Version;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.utils.Utils;
import net.bither.bitherj.utils.VarInt;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;

import javax.annotation.Nullable;

/**
 * A VersionMessage holds information exchanged during connection setup with another peer. Most
 * of the fields are not
 * particularly interesting. The subVer field, since BIP 14, acts as a User-Agent string would.
 * You can and should
 * append to or change the subVer for your own software so other implementations can identify it,
 * and you can look at
 * the subVer field received from other nodes to see what they are running. If blank,
 * it means the Satoshi client.<p>
 * <p/>
 * After creating yourself a VersionMessage, you can pass it to {@link }
 * to ensure it will be used for each new connection.
 */
public class VersionMessage extends Message {
    private static final long serialVersionUID = 7313594258967483180L;
    public static final int NODE_BITCOIN_CASH = 1 << 5;
    public static final long NODE_BLAKE2B = 1L << 28;

    /**
     * A services flag that denotes whether the peer has a copy of the block chain or not.
     */
    public static final int NODE_NETWORK = 1;
    public static final int NODE_BLOOM = 1 << 2;
    /**
     * Indicates that a node can be asked for blocks and transactions including witness data.
     */
    public static final int NODE_WITNESS = 1 << 3;

    /**
     * The version number of the protocol spoken.
     */
    public int clientVersion;
    /**
     * Flags defining what is supported. Right now {@link #NODE_NETWORK} is the only flag defined.
     */
    public long localServices;
    /**
     * What the other side believes the current time to be, in seconds.
     */
    public long time;
    /**
     * What the other side believes the address of this program is. Not used.
     */
    public PeerAddress myAddr;
    /**
     * What the other side believes their own address is. Not used.
     */
    public PeerAddress theirAddr;
    /**
     * An additional string that today the official client sets to the empty string. We treat it
     * as something like an
     * HTTP User-Agent header.
     */
    public String subVer;
    /**
     * How many blocks are in the chain, according to the other side.
     */
    public long bestHeight;
    /**
     * Whether or not to relay tx invs before a filter is received
     */
    public boolean relayTxesBeforeFilter;

    public VersionMessage(byte[] msg) throws ProtocolException {
        super(msg, 0);
    }

    // It doesn't really make sense to ever lazily parse a version message or to retain the
    // backing bytes.
    // If you're receiving this on the wire you need to check the protocol version and it will
    // never need to be sent
    // back down the wire.

    /**
     * Equivalent to VersionMessage(params, newBestHeight, true)
     */
    public VersionMessage(int newBestHeight) {
        this(newBestHeight, true);
    }

    public VersionMessage(int newBestHeight, boolean relayTxesBeforeFilter) {
        super();
        clientVersion = BitherjSettings.PROTOCOL_VERSION;
        localServices = 0;
        time = System.currentTimeMillis() / 1000;
        // Note that the official client doesn't do anything with these,
        // and finding out your own external IP address
        // is kind of tricky anyway, so we just put nonsense here for now.
        try {
            // We hard-code the IPv4 localhost address here rather than use InetAddress
            // .getLocalHost() because some
            // mobile phones have broken localhost DNS entries, also, this is faster.
            final byte[] localhost = {127, 0, 0, 1};
            myAddr = new PeerAddress(InetAddress.getByAddress(localhost), BitherjSettings.port, 0);
            theirAddr = new PeerAddress(InetAddress.getByAddress(localhost),
                    BitherjSettings.port, 0);
        } catch (UnknownHostException e) {
            throw new RuntimeException(e);  // Cannot happen (illegal IP length).
        }
        subVer = "/Bither" + Version.version + "/";
        bestHeight = newBestHeight;
        this.relayTxesBeforeFilter = relayTxesBeforeFilter;

        length = 85;
        if (protocolVersion > 31402) {
            length += 8;
        }
        length += VarInt.sizeOf(subVer.length()) + subVer.length();
    }

    @Override
    public void parse() throws ProtocolException {
        clientVersion = (int) readUint32();
        localServices = readUint64().longValue();
        time = readUint64().longValue();
        myAddr = new PeerAddress(bytes, cursor, 0, 26);
        cursor += myAddr.getMessageSize();
        theirAddr = new PeerAddress(bytes, cursor, 0, 26);
        cursor += theirAddr.getMessageSize();
        // uint64 localHostNonce  (random data)
        // We don't care about the localhost nonce. It's used to detect connecting back to
        // yourself in cases where
        // there are NATs and proxies in the way. However we don't listen for inbound connections
        // so it's irrelevant.
        readUint64();
        try {
            // Initialize default values for flags which may not be sent by old nodes
            subVer = "";
            bestHeight = 0;
            relayTxesBeforeFilter = true;
            if (!hasMoreBytes()) {
                return;
            }
            //   string subVer  (currently "")
            subVer = readStr();
            if (!hasMoreBytes()) {
                return;
            }
            //   int bestHeight (size of known block chain).
            bestHeight = readUint32();
            if (!hasMoreBytes()) {
                return;
            }
            relayTxesBeforeFilter = readBytes(1)[0] != 0;
        } finally {
            length = cursor - offset;
        }
    }

    @Override
    public void bitcoinSerializeToStream(OutputStream buf) throws IOException {
        Utils.uint32ToByteStreamLE(clientVersion, buf);
        Utils.uint32ToByteStreamLE(localServices, buf);
        Utils.uint32ToByteStreamLE(localServices >> 32, buf);
        Utils.uint32ToByteStreamLE(time, buf);
        Utils.uint32ToByteStreamLE(time >> 32, buf);
        try {
            // My address.
            myAddr.bitcoinSerialize(buf);
            // Their address.
            theirAddr.bitcoinSerialize(buf);
        } catch (UnknownHostException e) {
            throw new RuntimeException(e);  // Can't happen.
        } catch (IOException e) {
            throw new RuntimeException(e);  // Can't happen.
        }
        // Next up is the "local host nonce", this is to detect the case of connecting
        // back to yourself. We don't care about this as we won't be accepting inbound 
        // connections.
        Utils.uint32ToByteStreamLE(0, buf);
        Utils.uint32ToByteStreamLE(0, buf);
        // Now comes subVer.
        byte[] subVerBytes = subVer.getBytes("UTF-8");
        buf.write(new VarInt(subVerBytes.length).encode());
        buf.write(subVerBytes);
        // Size of known block chain.
        Utils.uint32ToByteStreamLE(bestHeight, buf);
        buf.write(relayTxesBeforeFilter ? 1 : 0);
    }

    /**
     * Returns true if the version message indicates the sender has a full copy of the block chain,
     * or if it's running in client mode (only has the headers).
     */
    public boolean hasBlockChain() {
        return (localServices & NODE_NETWORK) == NODE_NETWORK;
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof VersionMessage)) {
            return false;
        }
        VersionMessage other = (VersionMessage) o;
        return other.bestHeight == bestHeight &&
                other.clientVersion == clientVersion &&
                other.localServices == localServices &&
                other.time == time &&
                other.subVer.equals(subVer) &&
                other.myAddr.equals(myAddr) &&
                other.theirAddr.equals(theirAddr) &&
                other.relayTxesBeforeFilter == relayTxesBeforeFilter;
    }

    /**
     * VersionMessage does not handle cached byte array so should not have a cached checksum.
     */
    @Override
    protected byte[] getChecksum() {
        throw new UnsupportedOperationException();
    }

    /**
     * VersionMessage does not handle cached byte array so should not have a cached checksum.
     */
    @Override
    public void setChecksum(byte[] checksum) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int hashCode() {
        return (int) bestHeight ^ clientVersion ^ (int) localServices ^ (int) time ^ subVer
                .hashCode() ^ myAddr.hashCode() ^ theirAddr.hashCode() * (relayTxesBeforeFilter ?
                1 : 2);
    }

    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("\n");
        sb.append("client version: ").append(clientVersion).append("\n");
        sb.append("local services: ").append(localServices).append("\n");
        sb.append("time:           ").append(time).append("\n");
        sb.append("my addr:        ").append(myAddr).append("\n");
        sb.append("their addr:     ").append(theirAddr).append("\n");
        sb.append("sub version:    ").append(subVer).append("\n");
        sb.append("best height:    ").append(bestHeight).append("\n");
        sb.append("delay tx relay: ").append(relayTxesBeforeFilter).append("\n");
        return sb.toString();
    }

    public VersionMessage duplicate() {
        VersionMessage v = new VersionMessage((int) bestHeight, relayTxesBeforeFilter);
        v.clientVersion = clientVersion;
        v.localServices = localServices;
        v.time = time;
        v.myAddr = myAddr;
        v.theirAddr = theirAddr;
        v.subVer = subVer;
        return v;
    }

    /**
     * Appends the given user-agent information to the subVer field. The subVer is composed of a
     * series of
     * name:version pairs separated by slashes in the form of a path. For example a typical
     * subVer field for BitCoinJ
     * users might look like "/BitCoinJ:0.4-SNAPSHOT/MultiBit:1.2/" where libraries come further
     * to the left.<p>
     * <p/>
     * There can be as many components as you feel a need for, and the version string can be
     * anything, but it is
     * recommended to use A.B.C where A = major, B = minor and C = revision for software
     * releases, and dates for
     * auto-generated source repository snapshots. A valid subVer begins and ends with a slash,
     * therefore name
     * and version are not allowed to contain such characters. <p>
     * <p/>
     * Anything put in the "comments" field will appear in brackets and may be used for platform
     * info, or anything
     * else. For example, calling <tt>appendToSubVer("MultiBit", "1.0",
     * "Windows")</tt> will result in a subVer being
     * set of "/BitCoinJ:1.0/MultiBit:1.0(Windows)/. Therefore the / ( and ) characters are
     * reserved in all these
     * components. If you don't want to add a comment (recommended), pass null.<p>
     * <p/>
     * See <a href="https://en.bitcoin.it/wiki/BIP_0014">BIP 14</a> for more information.
     *
     * @param comments Optional (can be null) platform or other node specific information.
     * @throws IllegalArgumentException if name, version or comments contains invalid characters.
     */
    public void appendToSubVer(String name, String version, @Nullable String comments) {
        checkSubVerComponent(name);
        checkSubVerComponent(version);
        if (comments != null) {
            checkSubVerComponent(comments);
            subVer = subVer.concat(String.format("%s:%s(%s)/", name, version, comments));
        } else {
            subVer = subVer.concat(String.format("%s:%s/", name, version));
        }
    }

    public boolean canRelayTx(){
        return relayTxesBeforeFilter;
    }

    private static void checkSubVerComponent(String component) {
        if (component.contains("/") || component.contains("(") || component.contains(")")) {
            throw new IllegalArgumentException("name contains invalid characters");
        }
    }

    /**
     * Returns true if the clientVersion field is >= Pong.MIN_PROTOCOL_VERSION. If it is then
     * ping() is usable.
     */
    //public boolean isPingPongSupported() {
    //    return clientVersion >= Pong.MIN_PROTOCOL_VERSION;
    //}

    /**
     * Returns true if the clientVersion field is >= FilteredBlock.MIN_PROTOCOL_VERSION. If it is
     * then Bloom filtering
     * is available and the memory pool of the remote peer will be queried when the downloadData
     * property is true.
     */
    public boolean isBloomFilteringSupported() {
        return clientVersion >= FilteredBlockMessage.MIN_PROTOCOL_VERSION &&
                (clientVersion < 70011 || (localServices & NODE_BLOOM) != 0);
    }

    /** Returns true if a peer can be asked for blocks and transactions including witness data. */
    public boolean isWitnessSupported() {
        return (localServices & NODE_WITNESS) == NODE_WITNESS;
    }

}
