package net.bither.bitherj.core;

import net.bither.bitherj.crypto.ECKey;
import net.bither.bitherj.crypto.TransactionSignature;
import net.bither.bitherj.crypto.hd.DeterministicKey;
import net.bither.bitherj.crypto.hd.HDKeyDerivation;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IAddressProvider;
import net.bither.bitherj.db.IHDAccountAddressProvider;
import net.bither.bitherj.db.IHDAccountProvider;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.exception.TxBuilderException;
import net.bither.bitherj.qrcode.QRCodeTxTransport;
import net.bither.bitherj.script.ScriptBuilder;
import net.bither.bitherj.utils.HDAccountUtils;
import net.bither.bitherj.utils.Utils;

import org.junit.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.util.Collections.singletonList;
import static org.junit.Assert.*;

public class WalletSendTest {
    private final DeterministicKey root = HDKeyDerivation.createMasterPrivateKey(new byte[32])
            .deriveHardened(49).deriveHardened(0).deriveHardened(0);
    private final DeterministicKey receive = root.deriveSoftened(0);
    private final DeterministicKey change = root.deriveSoftened(1);
    private final String recipient = root.deriveSoftened(2).toAddress();
    private final List<Tx> parents = new ArrayList<>();
    private final List<HDAccount.HDAccountAddress> signing = new ArrayList<>();

    private Out input(long value, String address) {
        Tx parent = new Tx();
        Out out = parent.addOutput(value, address);
        byte[] hash = new byte[32];
        hash[0] = (byte) parents.size();
        parent.setTxHash(hash);
        out.setTxHash(hash);
        parents.add(parent);
        return out;
    }

    private Tx build(List<Out> inputs, long amount, long rate) throws TxBuilderException {
        return TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                singletonList(amount), singletonList(recipient), rate * 1000, true);
    }

    private void assertInsufficientAfterFees(List<Out> inputs, long amount) {
        try {
            build(inputs, amount, 10);
            fail("The remaining inputs cannot cover the requested payment and fee");
        } catch (TxBuilderException expected) {
            assertEquals(TxBuilderException.TxBuilderErrorType.TxCannotCalculate, expected.type);
        }
    }

    @Test public void skipCostlyMinimumInputsWithoutReducingFixedPayments() throws Exception {
        List<Out> inputs = Arrays.asList(input(546, receive.toAddress()), input(100000, receive.toAddress()));
        Tx fixed = build(inputs, 50000, 10);
        assertEquals(1, fixed.getIns().size());
        assertEquals(50000, fixed.amountSentToAddress(recipient));
        assertEquals(47730, fixed.amountSentToAddress(change.toAddress()));
        assertEquals(98070, build(inputs, 100546, 10).amountSentToAddress(recipient));
        assertEquals(546, build(inputs, 546, 10).amountSentToAddress(recipient));
        assertEquals(2, build(inputs, 100546, 1).getIns().size());
        assertInsufficientAfterFees(inputs, 100000);
    }

    @Test public void filteredSweepsCheckTheRecipientAmountAfterFees() throws Exception {
        checkSweepAmounts(546);
    }

    @Test public void unfilteredSweepsCheckTheRecipientAmountAfterFees() throws Exception {
        checkSweepAmounts(0);
    }

    private void checkSweepAmounts(long skipped) throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            // One compressed legacy input and one output cost 1,930 sats at 10 sat/vB.
            for (long payment : new long[]{1, 545, 546, 547}) {
                parents.clear();
                List<Out> inputs = new ArrayList<>();
                if (skipped > 0) inputs.add(input(skipped, wallet.address));
                inputs.add(input(1930 + payment, wallet.address));
                long balance = skipped + 1930 + payment;
                for (boolean hd : new boolean[]{true, false}) {
                    try {
                        Tx tx = hd ? build(inputs, balance, 10)
                                : wallet.buildTx(balance, recipient, wallet.address, 10000L, false);
                        assertTrue(payment >= 546);
                        assertEquals(payment, tx.amountSentToAddress(recipient));
                    } catch (TxBuilderException e) {
                        assertTrue(payment < 546);
                        assertEquals(TxBuilderException.TxBuilderErrorType.TxDustOut, e.type);
                    }
                }
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void minimumOnlyBalanceCanWaitForALowerRate() throws Exception {
        List<Out> inputs = Arrays.asList(input(546, receive.toAddress()), input(546, receive.toAddress()));
        assertEquals(546, build(inputs, 1092, 1).amountSentToAddress(recipient));
        assertInsufficientAfterFees(inputs, 1092);
    }

    @Test public void minimumInputsUseTheirOwnScriptSize() throws Exception {
        List<Out> inputs = Arrays.asList(input(546, receive.toAddress()),
                input(546, receive.toSegwitAddress()), input(100000, receive.toAddress()));
        Tx tx = build(inputs, 101092, 5);
        assertEquals(2, tx.getIns().size());
        assertArrayEquals(inputs.get(1).getTxHash(), tx.getIns().get(0).getPrevTxHash());
        assertEquals(1, build(inputs, 101092, 6).getIns().size());
    }

    @Test public void ordinaryAddressAlsoLeavesCostlyMinimumInputsUnspent() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            input(546, wallet.address);
            input(100000, wallet.address);
            Tx tx = wallet.buildTx(100546, recipient, wallet.address, 10000L, false);
            assertEquals(1, tx.getIns().size());
            assertEquals(98070, tx.amountSentToAddress(recipient));
            assertEquals(50000, wallet.buildTx(50000, recipient, wallet.address, 10000L, false)
                    .amountSentToAddress(recipient));
            assertEquals(2, parents.size());
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void monitoredQrUsesBothSegwitBranchesInInputOrder() throws Exception {
        ITxProvider txs = AbstractDb.txProvider;
        IHDAccountProvider accounts = AbstractDb.hdAccountProvider;
        IHDAccountAddressProvider hdAddresses = AbstractDb.hdAccountAddressProvider;
        IAddressProvider addresses = AbstractDb.addressProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            AbstractDb.hdAccountProvider = provider(IHDAccountProvider.class);
            AbstractDb.hdAccountAddressProvider = provider(IHDAccountAddressProvider.class);
            AbstractDb.addressProvider = provider(IAddressProvider.class);
            HDAccount account = new HDAccount(1);
            List<Out> inputs = new ArrayList<>();
            for (AbstractHD.PathType path : Arrays.asList(AbstractHD.PathType.EXTERNAL_BIP49_PATH,
                    AbstractHD.PathType.INTERNAL_BIP49_PATH)) {
                DeterministicKey key = (path.isExternal() ? receive : change).deriveSoftened(3);
                signing.add(new HDAccount.HDAccountAddress(key.getPubKey(), path, 3, true, 1));
                inputs.add(input(50000, key.toSegwitAddress()));
            }
            Tx tx = build(inputs, 75000, 5);
            String qr = QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account);
            QRCodeTxTransport decoded = QRCodeTxTransport.formatQRCodeTransport(qr);
            HDAccountCold cold = new HDAccountCold(1) {
                @Override protected DeterministicKey masterKey(CharSequence password) {
                    return HDKeyDerivation.createMasterPrivateKey(new byte[32]);
                }
            };
            List<byte[]> witnesses = cold.signHashHexes(decoded.getHashList(), decoded.getPathTypeIndexes(), null);
            List<byte[]> scripts = new ArrayList<>();
            for (int i = 0; i < 2; i++) {
                DeterministicKey expected = root.deriveSoftened(i).deriveSoftened(3);
                scripts.add(HDAccountUtils.getRedeemScript(expected.getPubKey()));
                assertEquals(signing.get(i).getPathType(), decoded.getPathTypeIndexes().get(i).pathType);
                assertArrayEquals(expected.getPubKey(), account.getSegwitSigningPubKey(signing.get(i)).getPubKey());
                byte[] hash = tx.getSegwitUnsignedInHashes(expected.getRedeemScript(), tx.getIns().get(i));
                assertArrayEquals(hash, Utils.hexStringToByteArray(decoded.getHashList().get(i)));
                byte[] witness = witnesses.get(i);
                byte[] signature = Arrays.copyOfRange(witness, 2, 2 + witness[1]);
                assertTrue(ECKey.verify(hash, TransactionSignature.decodeFromBitcoin(signature, true), expected.getPubKey()));
            }
            tx.signWithSignatures(scripts);
            tx.setWitnesses(witnesses);
            assertTrue(tx.verifySignatures());

            Tx other = build(inputs, 74000, 5);
            assertNotNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(other, recipient, account));
            other.signWithSignatures(scripts);
            other.setWitnesses(witnesses);
            assertFalse("A previous QR signature must not authorize a different payment", other.verifySignatures());

            signing.set(1, new HDAccount.HDAccountAddress(receive.deriveSoftened(3).getPubKey(),
                    AbstractHD.PathType.INTERNAL_BIP49_PATH, 3, true, 1));
            assertNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account));
            signing.remove(1);
            assertNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account));
        } finally {
            AbstractDb.txProvider = txs;
            AbstractDb.hdAccountProvider = accounts;
            AbstractDb.hdAccountAddressProvider = hdAddresses;
            AbstractDb.addressProvider = addresses;
        }
    }

    @Test public void segwitRequiresTheMatchingKeyAndCompleteWitness() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Tx tx = build(singletonList(input(50000, receive.toSegwitAddress())), 40000, 5);
            tx.setIsSegwitAddress(true);
            tx.signWithSignatures(singletonList(HDAccountUtils.getRedeemScript(receive.getPubKey())));
            assertFalse(tx.verifySignatures());
            byte[] witness = signWitness(tx, 0, receive);
            tx.setWitnesses(singletonList(witness));
            assertTrue(tx.verifySignatures());
            tx.setTxVer(2);
            assertFalse(tx.verifySignatures());
            tx.setTxVer(Tx.TX_VERSION);
            tx.setTxLockTime(1);
            assertFalse(tx.verifySignatures());
            tx.setTxLockTime(Tx.TX_LOCKTIME);
            tx.setWitnesses(singletonList(signWitness(tx, 0, change)));
            assertFalse(tx.verifySignatures());
            tx.signWithSignatures(singletonList(HDAccountUtils.getRedeemScript(change.getPubKey())));
            assertFalse("The redeem script must match the spent output", tx.verifySignatures());
            tx.signWithSignatures(singletonList(HDAccountUtils.getRedeemScript(receive.getPubKey())));
            tx.setWitnesses(singletonList(Arrays.copyOf(witness, witness.length - 1)));
            assertFalse(tx.verifySignatures());
            tx.setWitnesses(singletonList(witness));
            assertTrue(tx.verifySignatures());
            witness[1 + witness[1]] = 2; // Replace SIGHASH_ALL with SIGHASH_NONE.
            assertFalse(tx.verifySignatures());
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void mixedInputsVerifyBothLegacyAndSegwitSignatures() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Tx tx = build(Arrays.asList(input(50000, receive.toAddress()),
                    input(50000, change.toSegwitAddress())), 75000, 5);
            tx.setIsSegwitAddress(true);
            byte[] hash = tx.getUnsignedInHashes(tx.getIns().get(0));
            TransactionSignature signature = new TransactionSignature(receive.sign(hash),
                    TransactionSignature.SigHash.ALL, false);
            byte[] legacy = ScriptBuilder.createInputScript(signature, receive).getProgram();
            tx.signWithSignatures(Arrays.asList(legacy, HDAccountUtils.getRedeemScript(change.getPubKey())));
            byte[] witness = signWitness(tx, 1, change);
            tx.setWitnesses(Arrays.asList(new byte[]{0}, new byte[]{0}));
            assertFalse("The second input needs its own witness", tx.verifySignatures());
            tx.setWitnesses(Arrays.asList(new byte[]{0}, witness));
            assertTrue(tx.verifySignatures());
            tx.setIsSigned(true);
            assertTrue(tx.verifySignatures());
            legacy[5] ^= 1;
            assertFalse("A valid witness cannot replace a legacy signature", tx.verifySignatures());
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    private byte[] signWitness(Tx tx, int index, DeterministicKey key) {
        byte[] hash = tx.getSegwitUnsignedInHashes(key.getRedeemScript(), tx.getIns().get(index));
        return HDAccountUtils.getWitness(key.getPubKey(), HDAccountUtils.getSign(key, hash));
    }

    private <T> T provider(Class<T> type) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class[]{type}, (proxy, method, args) -> {
            switch (method.getName()) {
                case "getUnspendTxWithAddress": return parents;
                case "getTxPreOut": return parents.get(((byte[]) args[0])[0]).getOuts().get(0);
                case "getTxDetailByTxHash": return parents.get(((byte[]) args[0])[0]);
                case "hdAccountIsXRandom": case "hasMnemonicSeed": return false;
                case "getAddressAddMode": return Address.AddMode.Other;
                case "getHDAccountConfirmedBalance": return 100000L;
                case "getHDAccountUnconfirmedTx": return new ArrayList<Tx>();
                case "getSigningAddressesForInputs": return signing;
                case "getSegwitExternalPub": return receive.getPubKeyExtended();
                case "getSegwitInternalPub": return change.getPubKeyExtended();
                default: throw new AssertionError(method.getName());
            }
        }));
    }
}
