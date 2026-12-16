package net.bither.bitherj.message;

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.utils.Utils;

import java.io.IOException;
import java.io.OutputStream;

/** BIP133 describes the announcements a peer wants to receive, in satoshis per 1000 vbytes. */
public final class FeeFilterMessage extends Message {
    public static final int MIN_PROTOCOL_VERSION = 70013;
    private long feeRate;

    public FeeFilterMessage(byte[] payload) throws ProtocolException {
        super(payload, 0);
    }

    @Override
    protected void parse() throws ProtocolException {
        if (bytes.length != 8) throw new ProtocolException("Invalid feefilter length");
        feeRate = readInt64();
        if (feeRate < 0 || feeRate > BitherjSettings.MAX_MONEY) {
            throw new ProtocolException("Invalid feefilter rate");
        }
        length = 8;
    }

    public long getFeeRate() {
        return feeRate;
    }

    @Override
    protected void bitcoinSerializeToStream(OutputStream stream) throws IOException {
        Utils.int64ToByteStreamLE(feeRate, stream);
    }
}
