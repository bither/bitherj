package net.bither.bitherj.core;

import net.bither.bitherj.crypto.ECKey;
import net.bither.bitherj.crypto.TransactionSignature;
import net.bither.bitherj.crypto.hd.DeterministicKey;
import net.bither.bitherj.crypto.hd.HDKeyDerivation;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IAddressProvider;
import net.bither.bitherj.db.IBlockProvider;
import net.bither.bitherj.db.IHDAccountAddressProvider;
import net.bither.bitherj.db.IHDAccountProvider;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.exception.TxBuilderException;
import net.bither.bitherj.exception.TxBuilderException.TxBuilderErrorType;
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
        parent.setBlockNo(1);
        Out out = parent.addOutput(value, address);
        byte[] hash = new byte[32];
        hash[0] = (byte) parents.size();
        hash[1] = (byte) (parents.size() >>> 8);
        parent.setTxHash(hash);
        out.setTxHash(hash);
        parents.add(parent);
        return out;
    }

    private Tx build(List<Out> inputs, long amount, long rate) throws TxBuilderException {
        return TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                singletonList(amount), singletonList(recipient), rate * 1000, true);
    }

    @Test public void ordinaryFixedPaymentsCanUsePendingReceiptsForAmountAndFee() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        IBlockProvider blocks = AbstractDb.blockProvider;
        AbstractDb.blockProvider = provider(IBlockProvider.class);
        BlockChain chain = BlockChain.getInstance();
        Block tip = chain.lastBlock;
        try {
            chain.lastBlock = new Block();
            chain.lastBlock.setBlockNo(980000);
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            Out confirmed = input(100000, wallet.address);
            Out pending = input(546, wallet.address);
            parents.get(0).setBlockNo(980000);
            confirmed.setCoinDepth(980000 * confirmed.getOutValue());
            parents.get(1).setBlockNo(Tx.TX_UNCONFIRMED);
            parents.get(1).setSource(Tx.SourceType.network.getValue());
            for (boolean monitored : new boolean[]{false, true}) {
                Tx fixed = wallet.buildTx(50000, recipient, wallet.address, 10000L, monitored);
                assertEquals(1, fixed.getIns().size());
                assertArrayEquals(confirmed.getTxHash(), fixed.getIns().get(0).getPrevTxHash());
                assertEquals(2270, fixed.getFee());
                assertEquals(47730, fixed.amountSentToAddress(wallet.address));
                for (long amount : new long[]{100000, 100001}) {
                    try {
                        wallet.buildTx(amount, recipient, wallet.address, 10000L, monitored);
                        fail("The total balance cannot cover the fee");
                    } catch (TxBuilderException e) {
                        assertEquals(TxBuilderErrorType.TxNotEnoughFee, e.type);
                    }
                }
                Tx sweep = wallet.buildTx(100546, recipient, wallet.address, 10000L, monitored);
                assertEquals(2, sweep.getIns().size());
                assertEquals(97126, sweep.amountSentToAddress(recipient));
            }
            pending.setOutValue(5000);
            for (boolean monitored : new boolean[]{false, true}) {
                Tx exact = wallet.buildTx(98000, recipient, wallet.address, 10000L, monitored);
                assertEquals(1, exact.getIns().size());
                assertArrayEquals(confirmed.getTxHash(), exact.getIns().get(0).getPrevTxHash());
                assertEquals(2000, exact.getFee());
                for (long amount : new long[]{98071, 100001}) {
                    Tx fixed = wallet.buildTx(amount, recipient, wallet.address, 10000L, monitored);
                    assertEquals(2, fixed.getIns().size());
                    assertEquals(amount, fixed.amountSentToAddress(recipient));
                    assertEquals(3760, fixed.getFee());
                    assertEquals(105000 - amount - 3760, fixed.amountSentToAddress(wallet.address));
                }
            }
            parents.get(1).setSource(Tx.SourceType.self.getValue());
            assertEquals(2, wallet.buildTx(101000, recipient, wallet.address, 10000L, false).getIns().size());
            parents.get(1).setSource(Tx.SourceType.network.getValue());
            parents.get(1).setBlockNo(2);
            assertEquals(2, wallet.buildTx(101000, recipient, wallet.address, 10000L, false).getIns().size());
        } finally {
            chain.lastBlock = tip;
            AbstractDb.blockProvider = blocks;
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void hdFixedPaymentsPreferConfirmedReceiptsAndFallbackForFees() throws Exception {
        Out confirmed = input(100000, receive.toAddress());
        Out pending = input(150000, receive.toAddress());
        parents.get(1).setBlockNo(Tx.TX_UNCONFIRMED);
        parents.get(1).setSource(Tx.SourceType.network.getValue());
        List<Out> inputs = Arrays.asList(pending, confirmed);
        for (boolean monitored : new boolean[]{false, true}) {
            for (long amount : new long[]{50000, 98000, 98071, 151000, 250000}) {
                Tx tx = TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                        singletonList(amount), singletonList(recipient), 10000L, monitored);
                if (amount == 50000) {
                    assertEquals(1, tx.getIns().size());
                    assertArrayEquals(confirmed.getTxHash(), tx.getIns().get(0).getPrevTxHash());
                    assertEquals(47730, tx.amountSentToAddress(change.toAddress()));
                } else if (amount == 98000) {
                    assertEquals(1, tx.getIns().size());
                    assertArrayEquals(confirmed.getTxHash(), tx.getIns().get(0).getPrevTxHash());
                    assertEquals(2000, confirmed.getOutValue() - TxBuilder.getAmount(tx.getOuts()));
                } else if (amount == 98071) {
                    assertTrue(tx.getIns().stream().anyMatch(in -> Arrays.equals(in.getPrevTxHash(), pending.getTxHash())));
                } else {
                    assertEquals(2, tx.getIns().size());
                }
                assertEquals(amount == 250000 ? 246580 : amount, tx.amountSentToAddress(recipient));
            }
        }
    }

    @Test public void ordinarySweepsCheckDustAfterQrFeeAndCompactSizeAdjustment() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            Out first = input(10496, wallet.address);
            input(546, wallet.address);
            parents.get(1).setBlockNo(Tx.TX_UNCONFIRMED);
            checkOrdinarySweepBoundary(wallet, first, 11042, 30000L, true, 10500);

            parents.get(1).setBlockNo(1);
            for (int k = 2; k < 253; k++) input(546, wallet.address);
            first.setOutValue(13918);
            checkOrdinarySweepBoundary(wallet, first, 151510, 4000L, false, 150972);
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    private void checkOrdinarySweepBoundary(Address wallet, Out first, long balance, long rate,
                                            boolean monitored, long fee) throws Exception {
        try {
            wallet.buildTx(balance, recipient, wallet.address, rate, monitored);
            fail("The recipient would receive less than 546 satoshis");
        } catch (TxBuilderException e) {
            assertEquals(TxBuilderErrorType.TxDustOut, e.type);
        }
        first.setOutValue(first.getOutValue() + fee + 546 - balance);
        Tx sweep = wallet.buildTx(fee + 546, recipient, wallet.address, rate, monitored);
        assertEquals(parents.size(), sweep.getIns().size());
        assertEquals(546, sweep.amountSentToAddress(recipient));
    }

    @Test public void btcSweepsEnforceFeeFloorEvenWhenRoundedToZeroAndDistinguishDust() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            Out funding = input(100000, wallet.address);
            for (boolean hd : new boolean[]{false, true}) {
                for (long balance : new long[]{545, 546, 1091, 1092, 100000}) {
                    funding.setOutValue(balance);
                    try {
                        // One satoshi per kB rounds to zero for this transaction.
                        Tx tx = hd ? TxBuilder.getInstance().buildTxFromAllAddress(singletonList(funding), null,
                                singletonList(balance), singletonList(recipient), 1L, false)
                                : wallet.buildTx(balance, recipient, wallet.address, 1L, false);
                        assertTrue(balance >= 1092);
                        assertEquals(546, tx.getFee());
                        assertEquals(balance - 546, tx.amountSentToAddress(recipient));
                    } catch (TxBuilderException e) {
                        assertTrue(balance < 1092);
                        assertEquals(balance == 546 ? TxBuilderErrorType.TxNotEnoughFee : TxBuilderErrorType.TxDustOut, e.type);
                    }
                }
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    private void assertInsufficientAfterFees(List<Out> inputs, long amount) {
        try {
            build(inputs, amount, 10);
            fail("The inputs cannot cover the requested payment and fee");
        } catch (TxBuilderException expected) {
            assertEquals(TxBuilderErrorType.TxNotEnoughFee, expected.type);
        }
    }

    @Test public void hdFixedPaymentsPreferLargerInputsWithoutReorderingCandidates() throws Exception {
        Out small = input(546, receive.toAddress());
        Out large = input(100000, receive.toAddress());
        List<Out> inputs = Arrays.asList(small, large);
        Tx fixed = build(inputs, 50000, 10);
        assertEquals(1, fixed.getIns().size());
        assertArrayEquals(large.getTxHash(), fixed.getIns().get(0).getPrevTxHash());
        assertSame(small, inputs.get(0));
        assertEquals(50000, fixed.amountSentToAddress(recipient));
        assertEquals(47730, fixed.amountSentToAddress(change.toAddress()));
        assertEquals(546, build(inputs, 546, 10).amountSentToAddress(recipient));
        assertInsufficientAfterFees(inputs, 100000);
    }

    @Test public void fixedPaymentsUseEnoughInputsToCoverTheAmountAndFee() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            List<Out> inputs = Arrays.asList(input(10000, wallet.address),
                    input(10000, wallet.address), input(546, wallet.address));
            for (boolean monitored : new boolean[]{false, true}) {
                for (boolean hd : new boolean[]{false, true}) {
                    Tx fixed = fixedPayment(wallet, inputs, 18000, hd, monitored);
                    assertEquals(2, fixed.getIns().size());
                    assertEquals(18000, fixed.amountSentToAddress(recipient));

                    // Two inputs cover the fee without change. Adding 546 sat costs 596 sat.
                    for (long amount : new long[]{18582, 18583, 18632}) {
                        Tx exact = fixedPayment(wallet, inputs, amount, hd, monitored);
                        assertEquals(2, exact.getIns().size());
                        assertEquals(1, exact.getOuts().size());
                        assertEquals(amount, exact.amountSentToAddress(recipient));
                        assertEquals(20000 - amount, exact.getFee());
                        assertEquals(342, exact.getEstimationTxSize());
                    }
                    for (long amount : new long[]{18633, 20000, 20200, 20547}) {
                        try {
                            fixedPayment(wallet, inputs, amount, hd, monitored);
                            fail("An underfunded payment must not reduce the recipient amount");
                        } catch (TxBuilderException e) {
                            assertEquals(amount > 20546 ? TxBuilderErrorType.TxNotEnoughMoney
                                    : TxBuilderErrorType.TxNotEnoughFee, e.type);
                        }
                    }
                }
            }
            assertEquals(3, parents.size());
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void compareActualFeesAndKeepTheSelectedSize() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            for (boolean monitored : new boolean[]{false, true}) {
                for (boolean hd : new boolean[]{false, true}) {
                    for (int extra : new int[]{0, 1, 27}) {
                        parents.clear();
                        List<Out> inputs = new ArrayList<>();
                        inputs.add(input(12000, wallet.address));
                        for (int i = 0; i < extra; i++) inputs.add(input(extra == 1 ? 5000 : 1500, wallet.address));
                        Tx tx = hd ? TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                                singletonList(10000L), singletonList(recipient), 10000L, monitored)
                                : wallet.buildTx(10000, recipient, wallet.address, 10000L, monitored);
                        assertEquals(1, tx.getIns().size());
                        assertEquals(1, tx.getOuts().size());
                        assertEquals(10000, tx.amountSentToAddress(recipient));
                        assertEquals(2000, tx.getFee());
                        assertEquals(193, tx.getEstimationTxSize());
                    }
                    // With a lower rate two inputs can return change for less than burning the remainder.
                    parents.clear();
                    List<Out> inputs = Arrays.asList(input(11092, wallet.address), input(5000, wallet.address));
                    Tx cheaper = hd ? TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                            singletonList(10000L), singletonList(recipient), 1000L, monitored)
                            : wallet.buildTx(10000, recipient, wallet.address, 1000L, monitored);
                    assertEquals(2, cheaper.getIns().size());
                    assertEquals(2, cheaper.getOuts().size());
                    assertEquals(546, cheaper.getFee());
                    assertEquals(376, cheaper.getEstimationTxSize());
                }
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void monitoredNoChangeFeeIsNotAChangeAddress() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            List<Out> inputs = new ArrayList<>();
            inputs.add(input(15900, wallet.address));
            for (boolean extra : new boolean[]{false, true}) {
                if (extra) inputs.add(input(5000, wallet.address));
                Tx ordinary = wallet.buildTx(10000, recipient, wallet.address, 25000L, true);
                Tx hd = build(inputs, 10000, 25);
                for (Tx tx : Arrays.asList(ordinary, hd)) {
                    assertEquals(1, tx.getIns().size());
                    assertArrayEquals(inputs.get(0).getTxHash(), tx.getIns().get(0).getPrevTxHash());
                    assertEquals(1, tx.getOuts().size());
                    assertEquals(10000, tx.amountSentToAddress(recipient));
                    assertEquals(5900, tx.getFee());
                    assertEquals(193, tx.getEstimationTxSize());
                }
                String qr = QRCodeTxTransport.getPresignTxString(ordinary, null, recipient, QRCodeTxTransport.NO_HDM_INDEX);
                QRCodeTxTransport decoded = QRCodeTxTransport.formatQRCodeTransport(qr);
                assertEquals(5900, decoded.getFee());
                assertEquals(0, decoded.getChangeAmt());
                assertEquals(10000, decoded.getTo());
                assertEquals(recipient, decoded.getToAddress());
                assertEquals(1, decoded.getHashList().size());
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void shortQrFeeDoesNotDependOnRecipientOverflow() throws Exception {
        // 0x170c is 5900 sat. This recipient's hex payload also fits into a long.
        String recipientHex = "000000000000000000000000000000000000000001";
        String qr = "007428155163F2A5DF9DA66483ABF2EF4E828395BC/170c/" + recipientHex
                + "/2710/9F8F1DB965E7E21E4C02C5FF08081133AE39E33CA070C09393814D5590CD0610";
        QRCodeTxTransport decoded = QRCodeTxTransport.formatQRCodeTransport(qr);
        assertEquals(5900, decoded.getFee());
        assertEquals(0, decoded.getChangeAmt());
        assertEquals(10000, decoded.getTo());
        assertEquals(1, decoded.getHashList().size());
    }

    @Test public void noChangeChecksTargetRateAndDoesNotDiscardSpendableChange() throws Exception {
        Out funding = input(11929, receive.toAddress());
        List<Out> inputs = singletonList(funding);
        assertInsufficientAfterFees(inputs, 10000);
        funding.setOutValue(11930);
        assertEquals(1930, funding.getOutValue() - TxBuilder.getAmount(build(inputs, 10000, 10).getOuts()));
        try {
            TxBuilder.getInstance().buildTxFromAllAddress(inputs, null, singletonList(10000L),
                    singletonList(recipient), 10001L, false);
            fail("The fractional target needs one more satoshi");
        } catch (TxBuilderException e) {
            assertEquals(TxBuilderErrorType.TxNotEnoughFee, e.type);
        }
        for (long remainder : new long[]{545, 546, 547}) {
            funding.setOutValue(12270 + remainder);
            Tx tx = build(inputs, 10000, 10);
            assertEquals(remainder > 546 ? 547 : 0, tx.amountSentToAddress(change.toAddress()));
            assertEquals(remainder > 546 ? 227 : 193, tx.getEstimationTxSize());
        }
        // 227 vB at 4.2 sat/vB costs 953.4 sat. Rounding to 953 preserves 547 sat of change.
        funding.setOutValue(11500);
        Tx rounded = TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                singletonList(10000L), singletonList(recipient), 4200L, false);
        assertEquals(547, rounded.amountSentToAddress(change.toAddress()));
        assertEquals(953, funding.getOutValue() - TxBuilder.getAmount(rounded.getOuts()));
        funding.setOutValue(12000);
        Out witness = input(11800, receive.toSegwitAddress());
        Tx cheaper = build(Arrays.asList(funding, witness), 10000, 10);
        assertEquals(1, cheaper.getIns().size());
        assertArrayEquals(witness.getTxHash(), cheaper.getIns().get(0).getPrevTxHash());
        assertEquals(1800, witness.getOutValue() - TxBuilder.getAmount(cheaper.getOuts()));
        assertEquals(136, cheaper.getEstimationTxSize());
    }

    private Tx fixedPayment(Address wallet, List<Out> inputs, long amount, boolean hd,
                            boolean monitored) throws TxBuilderException {
        return hd ? TxBuilder.getInstance().buildTxFromAllAddress(inputs, change.toAddress(),
                singletonList(amount), singletonList(recipient), 4000L, monitored)
                : wallet.buildTx(amount, recipient, wallet.address, 4000L, monitored);
    }

    @Test public void oversizedChangeMustNotDisplaceAFundedNoChangePayment() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            List<Out> inputs = new ArrayList<>();
            for (int i = 0; i < 671; i++) inputs.add(input(10000, wallet.address));
            // The alternative pays 100,059 sat, but exceeds the 100,000 byte limit.
            long amount = 670 * 10000 - 100096;
            Tx ordinary = wallet.buildTx(amount, recipient, wallet.address, 1000L, false);
            for (Tx tx : Arrays.asList(ordinary, build(inputs, amount, 1))) {
                assertEquals(670, tx.getIns().size());
                assertEquals(1, tx.getOuts().size());
                assertEquals(99876, tx.getEstimationTxSize());
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void hdSizeLimitUsesOnlySelectedInputs() throws Exception {
        List<Out> inputs = new ArrayList<>();
        inputs.add(input(100000, receive.toAddress()));
        for (int i = 0; i < 670; i++) inputs.add(input(1000, receive.toAddress()));
        Tx small = build(inputs, 10000, 1);
        assertEquals(1, small.getIns().size());
        assertEquals(227, small.getEstimationTxSize());
        assertEquals(89454, small.amountSentToAddress(change.toAddress()));
        // Both a large fixed payment and a sweep actually need all 671 inputs.
        long balance = TxBuilder.getAmount(inputs);
        for (long amount : new long[]{balance - 100100, balance}) {
            try {
                build(inputs, amount, 1);
                fail("All 671 inputs exceed the size limit");
            } catch (TxBuilderException e) {
                assertEquals(TxBuilderErrorType.TxMaxSize, e.type);
            }
        }
    }

    @Test public void unusedMixedInputsDoNotPreventCheaperChange() throws Exception {
        List<Out> inputs = new ArrayList<>();
        inputs.add(input(11100, receive.toAddress()));
        for (int i = 1; i < 673; i++) inputs.add(input(1000, i < 667 ? receive.toAddress() : receive.toSegwitAddress()));
        // Adding a second input returns change and reduces the fee from 900 to 546 sat.
        Tx tx = build(inputs, 10200, 1);
        assertEquals(2, tx.getIns().size());
        assertEquals(2, tx.getOuts().size());
        assertEquals(1354, tx.amountSentToAddress(change.toAddress()));
    }

    @Test public void sweepsCountAllInputsAgainstTheSizeLimit() {
        List<Out> inputs = new ArrayList<>();
        inputs.add(input(10000, receive.toAddress()));
        inputs.add(input(10000, receive.toAddress()));
        for (int i = 0; i < 670; i++) inputs.add(input(546, receive.toAddress()));
        try {
            build(inputs, TxBuilder.getAmount(inputs), 1);
            fail("A sweep using all inputs exceeds the size limit");
        } catch (TxBuilderException e) {
            assertEquals(TxBuilderErrorType.TxMaxSize, e.type);
        }
    }

    @Test public void insufficientFeesAreDistinctFromOtherFailures() {
        List<Out> inputs = singletonList(input(10000, receive.toAddress()));
        assertInsufficientAfterFees(inputs, 9900);
        assertInsufficientAfterFees(singletonList(input(1930, receive.toAddress())), 1930);
        assertEquals(TxBuilderErrorType.TxCannotCalculate, new TxBuilderException().type);
    }

    @Test public void splitPaymentsDistinguishFeeShortfallsFromMissingInputs() throws Exception {
        for (long balance : new long[]{0, 546, 100000}) {
            List<Out> inputs = new ArrayList<>();
            if (balance > 0) inputs.add(input(balance, receive.toAddress()));
            try {
                List<Tx> txs = TxBuilder.getInstance().buildSplitCoinTxsFromAllAddress(inputs,
                        change.toAddress(), singletonList(balance), singletonList(recipient),
                        SplitCoin.BCC, false);
                assertEquals(100000, balance);
                assertEquals(1, txs.size());
            } catch (TxBuilderException e) {
                assertTrue(balance < 100000);
                assertEquals(balance == 0 ? TxBuilderErrorType.TxCannotCalculate
                        : TxBuilderErrorType.TxNotEnoughFee, e.type);
            }
        }
    }

    @Test public void sweepsWithSmallInputsCheckTheRecipientAmountAfterFees() throws Exception {
        checkSweepAmounts(546);
        checkSweepAmounts(1000);
    }

    @Test public void singleInputSweepsCheckTheRecipientAmountAfterFees() throws Exception {
        checkSweepAmounts(0);
    }

    private void checkSweepAmounts(long smallInput) throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            // One or two legacy inputs and a single output at 10 sat/vB.
            long fee = smallInput == 0 ? 1930 : 3420;
            for (long payment : new long[]{1, 545, 546, 547}) {
                parents.clear();
                List<Out> inputs = new ArrayList<>();
                long balance = fee + payment;
                if (smallInput > 0) inputs.add(input(smallInput, wallet.address));
                inputs.add(input(balance - smallInput, wallet.address));
                for (boolean hd : new boolean[]{true, false}) {
                    try {
                        Tx tx = hd ? build(inputs, balance, 10)
                                : wallet.buildTx(balance, recipient, wallet.address, 10000L, false);
                        assertTrue(payment >= 546);
                        assertEquals(inputs.size(), tx.getIns().size());
                        assertEquals(payment, tx.amountSentToAddress(recipient));
                        assertEquals(fee, tx.getFee());
                    } catch (TxBuilderException e) {
                        assertTrue(payment < 546);
                        assertEquals(TxBuilderErrorType.TxDustOut, e.type);
                    }
                }
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void sweepsMustUseAllInputsOrFailIfFeesExceedTheBalance() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            List<Out> inputs = new ArrayList<>();
            inputs.add(input(10000, wallet.address));
            inputs.add(input(546, wallet.address));
            for (int i = 0; i < 15; i++) inputs.add(input(1000, wallet.address));

            // All 17 inputs cost 25,770 sats at 10 sat/vB. A partial sweep would fit.
            assertInsufficientAfterFees(inputs, 25546);
            try {
                wallet.buildTx(25546, recipient, wallet.address, 10000L, false);
                fail("A sweep must not leave small inputs behind");
            } catch (TxBuilderException e) {
                assertEquals(TxBuilderErrorType.TxNotEnoughFee, e.type);
            }
            for (Tx tx : Arrays.asList(build(inputs, 25546, 1),
                    wallet.buildTx(25546, recipient, wallet.address, 1000L, false))) {
                assertEquals(17, tx.getIns().size());
                assertEquals(1, tx.getOuts().size());
                assertEquals(2577, tx.getFee());
                assertEquals(22969, tx.amountSentToAddress(recipient));
            }
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void monitoredSweepCanAdjustTheFeeWithoutRecursing() throws Exception {
        List<Out> inputs = new ArrayList<>();
        for (int i = 0; i < 19; i++) inputs.add(input(100000, receive.toAddress()));
        inputs.add(input(546, receive.toAddress()));
        Tx tx = build(inputs, 1900546, 500);
        assertEquals(20, tx.getIns().size());
        // The QR format requires 6,087 adjustments of 10 sats for this fee.
        assertEquals(3024, tx.getEstimationTxSize());
        assertEquals(1900546 - 1572870, tx.amountSentToAddress(recipient));
    }

    @Test public void hdFixedPaymentsCompareCoinDepthAsUnsigned() throws Exception {
        IBlockProvider blocks = AbstractDb.blockProvider;
        AbstractDb.blockProvider = provider(IBlockProvider.class);
        BlockChain chain = BlockChain.getInstance();
        Block savedTip = chain.getLastBlock();
        try {
            int height = 980_000;
            chain.lastBlock = new Block();
            chain.lastBlock.setBlockNo(height);
            // HD inputs have zero stored depth. Test both sides of the sign bit and a 100,000 BTC balance.
            long boundary = Long.MAX_VALUE / (height + 1L) + 1;
            Out small = input(546, receive.toAddress());
            for (long value : new long[]{boundary - 1, boundary, 10_000_000_000_000L - 546}) {
                Out large = input(value, receive.toAddress());
                Tx tx = build(Arrays.asList(small, large), 50_000, 10);
                assertEquals(1, tx.getIns().size());
                assertArrayEquals(large.getTxHash(), tx.getIns().get(0).getPrevTxHash());
                assertEquals(50_000, tx.amountSentToAddress(recipient));
                assertEquals(2_270, value - TxBuilder.getAmount(tx.getOuts()));
            }
        } finally {
            chain.lastBlock = savedTip;
            AbstractDb.blockProvider = blocks;
        }
    }

    @Test public void hdFixedPaymentsBreakEqualDepthAndValueTiesByOutpoint() throws Exception {
        Out first = input(30000, receive.toAddress());
        Out second = first.getTx().addOutput(30000, receive.toAddress());
        Out third = input(30000, receive.toAddress());
        List<Out> inputs = Arrays.asList(third, second, first);
        Tx tx = build(inputs, 50000, 10);
        assertEquals(2, tx.getIns().size());
        assertArrayEquals(first.getTxHash(), tx.getIns().get(0).getPrevTxHash());
        assertArrayEquals(second.getTxHash(), tx.getIns().get(1).getPrevTxHash());
        assertEquals(0, tx.getIns().get(0).getPrevOutSn());
        assertEquals(1, tx.getIns().get(1).getPrevOutSn());
        assertEquals(50000, tx.amountSentToAddress(recipient));
        assertEquals(6240, tx.amountSentToAddress(change.toAddress()));
    }

    @Test public void minimumOnlyBalanceCanWaitForALowerRate() throws Exception {
        List<Out> inputs = Arrays.asList(input(546, receive.toAddress()), input(546, receive.toAddress()));
        assertEquals(546, build(inputs, 1092, 1).amountSentToAddress(recipient));
        assertInsufficientAfterFees(inputs, 1092);
    }

    @Test public void hdFixedPaymentsLeaveUnusedMinimumInputsForSweeps() throws Exception {
        List<Out> inputs = Arrays.asList(input(546, receive.toAddress()),
                input(546, receive.toSegwitAddress()), input(100000, receive.toAddress()));
        for (long rate : new long[]{5, 6}) {
            Tx tx = build(inputs, 50000, rate);
            assertEquals(1, tx.getIns().size());
            assertArrayEquals(inputs.get(2).getTxHash(), tx.getIns().get(0).getPrevTxHash());
        }
        Tx sweep = build(inputs, 101092, 5);
        assertEquals(3, sweep.getIns().size());
        assertEquals(98922, sweep.amountSentToAddress(recipient));
    }

    @Test public void ordinaryAndHdPaymentsSelectByCoinDepthAndSweepAllInputs() throws Exception {
        ITxProvider saved = AbstractDb.txProvider;
        IBlockProvider blocks = AbstractDb.blockProvider;
        AbstractDb.blockProvider = provider(IBlockProvider.class);
        BlockChain chain = BlockChain.getInstance();
        Block savedTip = chain.getLastBlock();
        try {
            chain.lastBlock = new Block();
            chain.lastBlock.setBlockNo(1000);
            AbstractDb.txProvider = provider(ITxProvider.class);
            Address wallet = new Address();
            wallet.address = receive.toAddress();
            wallet.pubKey = receive.getPubKey();
            Out large = input(100000, wallet.address);
            Out small = input(546, wallet.address);
            large.setCoinDepth(1000 * large.getOutValue());
            small.setCoinDepth(500 * small.getOutValue());
            Tx tx = wallet.buildTx(100546, recipient, wallet.address, 10000L, false);
            assertEquals(2, tx.getIns().size());
            assertEquals(97126, tx.amountSentToAddress(recipient));
            assertEquals(3420, tx.getFee());
            Tx fixed = wallet.buildTx(50000, recipient, wallet.address, 10000L, false);
            assertEquals(2, fixed.getIns().size());
            assertArrayEquals(small.getTxHash(), fixed.getIns().get(0).getPrevTxHash());
            assertEquals(50000, fixed.amountSentToAddress(recipient));
            Tx hd = build(Arrays.asList(large, small), 50000, 10);
            assertEquals(2, hd.getIns().size());
            assertArrayEquals(small.getTxHash(), hd.getIns().get(0).getPrevTxHash());
            assertEquals(46786, hd.amountSentToAddress(change.toAddress()));
            // The later single input still qualifies when legacy rounding restores its change.
            Tx rounded = wallet.buildTx(98500, recipient, wallet.address, 4200L, false);
            assertEquals(1, rounded.getIns().size());
            assertEquals(547, rounded.amountSentToAddress(wallet.address));
            assertEquals(953, rounded.getFee());
            small.setCoinDepth(1000 * small.getOutValue());
            Tx sameAge = wallet.buildTx(50000, recipient, wallet.address, 10000L, false);
            assertEquals(1, sameAge.getIns().size());
            assertArrayEquals(large.getTxHash(), sameAge.getIns().get(0).getPrevTxHash());
            assertEquals(2, parents.size());
        } finally {
            chain.lastBlock = savedTip;
            AbstractDb.blockProvider = blocks;
            AbstractDb.txProvider = saved;
        }
    }

    @Test public void monitoredNoChangeQrRequiresAMatchingFirstInput() throws Exception {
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
            for (AbstractHD.PathType path : Arrays.asList(AbstractHD.PathType.EXTERNAL_ROOT_PATH,
                    AbstractHD.PathType.EXTERNAL_BIP49_PATH)) {
                HDAccount.HDAccountAddress sender = new HDAccount.HDAccountAddress(
                        receive.deriveSoftened(3).getPubKey(), path, 3, true, 1);
                signing.clear();
                signing.add(sender);
                Out funding = input(100000, sender.getAddress());
                for (long amount : new long[]{98000, 100000}) {
                    Tx tx = build(singletonList(funding), amount, 10);
                    assertEquals(1, tx.getOuts().size());
                    String qr = QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account);
                    assertEquals(sender.getAddress(), QRCodeTxTransport.formatQRCodeTransport(qr).getMyAddress());

                    // The saved address still matches the signing path, but the previous script does not.
                    String other = path.isSegwit() ? change.toSegwitAddress() : change.toAddress();
                    tx.getIns().get(0).setPrevOutScript(ScriptBuilder.createOutputScript(other).getProgram());
                    assertNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account));
                    tx.getIns().get(0).setPrevOutScript(null);
                    assertNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account));
                }
            }
        } finally {
            AbstractDb.txProvider = txs;
            AbstractDb.hdAccountProvider = accounts;
            AbstractDb.hdAccountAddressProvider = hdAddresses;
            AbstractDb.addressProvider = addresses;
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
            tx.setTxVer(2);
            assertNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account));
            tx.setTxVer(Tx.TX_VERSION);
            tx.setTxLockTime(1);
            assertNull(QRCodeTxTransport.getHDAccountMonitoredUnsignedTx(tx, recipient, account));
            tx.setTxLockTime(Tx.TX_LOCKTIME);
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

    @Test public void mixedLegacyAnyoneCanPayHashesMatchIOS() {
        Tx tx = new Tx();
        In legacy = tx.addInput(input(50000, receive.toAddress()));
        tx.addInput(input(50000, change.toSegwitAddress()));
        tx.addOutput(75000, recipient);
        tx.addOutput(23405, change.toAddress());
        tx.setIsSegwitAddress(true);

        // Bitheri digests for the same mixed transaction with ANYONECANPAY on input 0.
        byte[] script = legacy.getPrevOutScript();
        assertEquals("03C113F35162A06C40CE06152B9A6337F2A827B3E9B4A59BD7A0DFEEC5E3FBD9",
                Utils.bytesToHexString(tx.hashForSignature(0, script, TransactionSignature.SigHash.ALL, true)));
        assertEquals("55B851E89DD14AD6DF53A89B321C3F3ED26BFAD71315EC6C7DD22093C05D476B",
                Utils.bytesToHexString(tx.hashForSignature(0, script, TransactionSignature.SigHash.NONE, true)));
        assertEquals("EFB05F2B8D1CD0C41CCAD115C867DD48A3AF3E2E422E6AA36449D230DD5C0599",
                Utils.bytesToHexString(tx.hashForSignature(0, script, TransactionSignature.SigHash.SINGLE, true)));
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
                case "cleanOldBlock": case "getLastBlock": case "getLastOrphanBlock": return null;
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
