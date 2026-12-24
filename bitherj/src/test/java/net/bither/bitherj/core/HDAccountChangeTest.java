package net.bither.bitherj.core;

import net.bither.bitherj.core.AbstractHD.PathType;
import net.bither.bitherj.core.HDAccount.HDAccountAddress;
import net.bither.bitherj.crypto.hd.DeterministicKey;
import net.bither.bitherj.crypto.hd.HDKeyDerivation;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IAddressProvider;
import net.bither.bitherj.db.IHDAccountAddressProvider;
import net.bither.bitherj.db.IHDAccountProvider;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.exception.TxBuilderException;
import net.bither.bitherj.script.Script;
import net.bither.bitherj.utils.HDAccountUtils;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static java.util.Collections.emptyList;
import static java.util.Collections.singletonList;
import static net.bither.bitherj.core.AbstractHD.PathType.*;
import static org.junit.Assert.*;

public class HDAccountChangeTest {
    private final IHDAccountProvider accounts = AbstractDb.hdAccountProvider;
    private final IHDAccountAddressProvider addresses = AbstractDb.hdAccountAddressProvider;
    private final IAddressProvider ordinary = AbstractDb.addressProvider;
    private final ITxProvider transactions = AbstractDb.txProvider;
    private final Map<PathType, Map<Integer, HDAccountAddress>> rows = new EnumMap<>(PathType.class);
    private final DeterministicKey root = HDKeyDerivation.createMasterPrivateKey(new byte[32])
            .deriveHardened(49).deriveHardened(0).deriveHardened(0);
    private final String recipient = root.deriveSoftened(2).toAddress();
    private byte[] external = root.deriveSoftened(0).getPubKeyExtended();
    private byte[] internal = root.deriveSoftened(1).getPubKeyExtended();
    private final DeterministicKey regular = root.deriveSoftened(8);
    private byte[] regularPub = regular.getPubKeyExtended();
    private int issued = -1;
    private int issuedReceiving = -1;
    private boolean hot = true;

    @Before public void setUp() {
        for (PathType path : PathType.values()) rows.put(path, new HashMap<Integer, HDAccountAddress>());
        Out funding = new Tx().addOutput(100000, root.toAddress());
        funding.setTxHash(new byte[32]);
        Object db = Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{IHDAccountProvider.class, IHDAccountAddressProvider.class, IAddressProvider.class, ITxProvider.class},
                (proxy, method, args) -> {
            switch (method.getName()) {
                case "hdAccountIsXRandom": return false;
                case "hasMnemonicSeed": return hot;
                case "getAddressAddMode": return Address.AddMode.Other;
                case "getHDAccountEncryptSeed": return hot ? "test" : null;
                case "addHDAccountSegwitPub":
                    assertNull(external);
                    assertNull(internal);
                    external = (byte[]) args[1];
                    internal = (byte[]) args[2];
                    return null;
                // As in the database provider, return a fresh buffer for each derivation.
                case "getInternalPub": return regularPub == null ? null : regularPub.clone();
                case "getSegwitExternalPub": return external == null ? null : external.clone();
                case "getSegwitInternalPub": return internal == null ? null : internal.clone();
                case "getUnspendOutByHDAccount": return singletonList(funding);
                case "getPubs":
                    HDAccountAddress address = rows.get(args[1]).get(0);
                    return address == null ? emptyList() : singletonList(address.getPub());
                case "getUnspendOutCountByHDAccountWithPath":
                case "getUnconfirmedSpentOutCountByHDAccountWithPath": return 0;
                case "getUnspendOutByHDAccountWithPath":
                case "getUnconfirmedSpentOutByHDAccountWithPath": return emptyList();
                case "getPublishedTxs": return emptyList();
                case "unSyncedAddressCount": return 0;
                case "allGeneratedAddressCount":
                    return ((PathType) args[1]).isSegwit() ? rows.get(args[1]).size() : 100;
                case "requestNewReceivingAddress":
                    PathType[] paths = (PathType[]) args[1];
                    if (paths.length > 0 && paths[0] == EXTERNAL_BIP49_PATH
                            && rows.get(EXTERNAL_BIP49_PATH).containsKey(issuedReceiving + 1)) issuedReceiving++;
                    return true;
                case "issuedIndex":
                    if (args[1] == EXTERNAL_BIP49_PATH) return issuedReceiving;
                    return args[1] == INTERNAL_BIP49_PATH ? issued : -1;
                case "addressForPath": return rows.get(args[1]).get(args[2]);
                case "getBelongAccountAddresses":
                    LinkedHashSet<String> existing = new LinkedHashSet<>();
                    for (Map<Integer, HDAccountAddress> branch : rows.values()) {
                        for (HDAccountAddress row : branch.values()) {
                            if (((List<?>) args[0]).contains(row.getAddress())) existing.add(row.getAddress());
                        }
                    }
                    return existing;
                case "missingAddressIndexes":
                    Set<Integer> missing = new LinkedHashSet<>();
                    for (int i = (int) args[2]; i < (int) args[2] + (int) args[3]; i++) {
                        if (!rows.get(args[1]).containsKey(i)) missing.add(i);
                    }
                    return missing;
                case "addAddress":
                    for (Object item : (List<?>) args[0]) {
                        HDAccountAddress a = (HDAccountAddress) item;
                        assertNull(rows.get(a.getPathType()).put(a.getIndex(), a));
                    }
                    return null;
                default: throw new AssertionError(method.getName());
            }
        });
        AbstractDb.hdAccountProvider = (IHDAccountProvider) db;
        AbstractDb.hdAccountAddressProvider = (IHDAccountAddressProvider) db;
        AbstractDb.addressProvider = (IAddressProvider) db;
        AbstractDb.txProvider = (ITxProvider) db;
    }

    @After public void tearDown() {
        AbstractDb.hdAccountProvider = accounts;
        AbstractDb.hdAccountAddressProvider = addresses;
        AbstractDb.addressProvider = ordinary;
        AbstractDb.txProvider = transactions;
    }

    private HDAccount account() {
        return new HDAccount(1) {
            @Override public void updateBalance() {}
            @Override protected DeterministicKey masterKey(CharSequence password) {
                return HDKeyDerivation.createMasterPrivateKey(new byte[32]);
            }
        };
    }

    @Test public void filterMatchesBothReceivingAndSpendingFromAnExternalBip49Address() throws Exception {
        HDAccount account = account();
        int initial = account.elementCountForBloomFilter();
        DeterministicKey key = root.deriveSoftened(0).deriveSoftened(0);
        rows.get(EXTERNAL_BIP49_PATH).put(0,
                new HDAccountAddress(key.getPubKey(), EXTERNAL_BIP49_PATH, 0, true, 1));
        assertEquals(initial + 3, account.elementCountForBloomFilter());
        BloomFilter filter = new BloomFilter(initial + 3, 0.00001, 42);
        account.addElementsForBloomFilter(filter);
        BloomFilter wire = new BloomFilter(filter.bitcoinSerialize());
        Out receipt = new Tx().addOutput(10000, key.toSegwitAddress());
        Script spend = new Script(HDAccountUtils.getRedeemScript(key.getPubKey()));
        assertTrue(wire.contains(key.getPubKey()));
        assertTrue(wire.contains(receipt.getScriptPubKey().getChunks().get(1).data));
        assertTrue(wire.contains(spend.getChunks().get(0).data));
    }

    @Test public void activationAndTopUpRepairOnlyMissingIndexes() throws Exception {
        external = internal = null;
        HDAccount account = account();
        Map<Integer, HDAccountAddress> change = rows.get(INTERNAL_BIP49_PATH);
        account.addSegwitPub("test");
        assertTrue(account.hasCompleteSegwitAddresses());
        assertArrayEquals(root.deriveSoftened(0).getPubKeyExtended(), external);
        assertArrayEquals(root.deriveSoftened(1).getPubKeyExtended(), internal);
        HDAccountAddress existing = change.get(1);
        rows.get(EXTERNAL_BIP49_PATH).remove(17);
        change.remove(0);
        assertFalse(account.hasCompleteSegwitAddresses());
        account.addSegwitPub("test");
        assertTrue(account.hasCompleteSegwitAddresses());
        assertSame(existing, change.get(1));
        issued = 0;
        change.remove(53);
        account.supplyEnoughKeys(true);
        assertTrue(account.hasCompleteSegwitAddresses());
        assertNotNull(change.get(53));
        assertNotNull(change.get(100));
        assertSame(existing, change.get(1));
        Tx tx = account.newTx(recipient, 50000L, true, 10000L, false);
        assertEquals(47730, tx.amountSentToAddress(existing.getAddress()));
        assertSame(existing, change.get(1));
    }

    @Test public void sendingNeverFillsMissingChangeFromTheStoredBranch() throws Exception {
        issued = 0;
        Map<Integer, HDAccountAddress> change = rows.get(INTERNAL_BIP49_PATH);
        HDAccountAddress later = new HDAccountAddress(root.deriveSoftened(1).deriveSoftened(2).getPubKey(),
                INTERNAL_BIP49_PATH, 2, true, 1);
        change.put(2, later);
        byte[] otherSeed = new byte[32];
        otherSeed[0] = 1;
        byte[] otherBranch = HDKeyDerivation.createMasterPrivateKey(otherSeed)
                .deriveHardened(49).deriveHardened(0).deriveHardened(0).deriveSoftened(1).getPubKeyExtended();
        for (byte[] branch : new byte[][]{internal, otherBranch}) {
            internal = branch;
            hot = false;
            assertChangeUnavailable(account());
            hot = true;
            assertChangeUnavailable(account());
            assertEquals(1, change.size());
            assertSame(later, change.get(2));
            assertEquals(0, issued);
        }
    }

    @Test public void automaticTopUpsCheckTheChangeBranchBeforeFillingGaps() throws Exception {
        HDAccount account = account();
        account.addSegwitPub("test");
        Map<Integer, HDAccountAddress> change = rows.get(INTERNAL_BIP49_PATH);
        String expected = change.remove(0).getAddress();
        HDAccountAddress later = change.get(1);
        byte[] correct = internal;
        internal = root.deriveSoftened(2).getPubKeyExtended();
        for (boolean hasSeed : new boolean[]{false, true}) {
            hot = hasSeed;
            account = account();
            assertTrue(account.requestNewReceivingAddress(EXTERNAL_BIP49_PATH));
            assertNull(change.get(0));
            account.supplyEnoughKeys(false);
            assertNull(change.get(0));
            assertSame(later, change.get(1));
            assertChangeUnavailable(account);
        }
        internal = correct;
        account.supplyEnoughKeys(false);
        assertEquals(expected, change.get(0).getAddress());
        assertFalse(change.get(0).isSyncedComplete());
        assertEquals(47730, account.newTx(recipient, 50000L, true, 10000L, false).amountSentToAddress(expected));

        change.clear();
        account.supplyEnoughKeys(true);
        assertTrue(change.isEmpty());
        assertChangeUnavailable(account);
        account.addSegwitPub("test");
        assertEquals(expected, change.get(0).getAddress());
    }

    @Test public void receivingGapRejectsAnotherWalletsKey() {
        byte[] seed = new byte[32];
        seed[0] = 1;
        checkReceivingGap(HDKeyDerivation.createMasterPrivateKey(seed)
                .deriveHardened(49).deriveHardened(0).deriveHardened(0).deriveSoftened(0).getPubKeyExtended());
    }

    @Test public void receivingGapCannotInsertAnExistingChangeAddress() {
        checkReceivingGap(internal);
    }

    private void checkReceivingGap(byte[] wrongBranch) {
        account().addSegwitPub("test");
        Map<Integer, HDAccountAddress> receive = rows.get(EXTERNAL_BIP49_PATH);
        String expected = receive.remove(1).getAddress();
        HDAccountAddress next = receive.get(2);
        HDAccountAddress change = rows.get(INTERNAL_BIP49_PATH).get(1);
        byte[] correct = external;
        external = wrongBranch;
        for (boolean hasSeed : new boolean[]{false, true}) {
            hot = hasSeed;
            HDAccount wallet = account();
            assertTrue(wallet.requestNewReceivingAddress(EXTERNAL_BIP49_PATH));
            assertEquals(0, issuedReceiving);
            assertNull(receive.get(1));
            wallet.supplyEnoughKeys(false);
            assertEquals(99, receive.size());
            assertSame(next, receive.get(2));
            assertSame(change, rows.get(INTERNAL_BIP49_PATH).get(1));
        }
        external = correct;
        account().supplyEnoughKeys(false);
        assertEquals(expected, receive.get(1).getAddress());
        assertFalse(receive.get(1).isSyncedComplete());
        assertNotNull(receive.get(100));
        assertEquals(0, issuedReceiving);
    }

    @Test public void receivingRepairNeedsAnExistingAddressOrVerifiedSeed() {
        HDAccount wallet = account();
        wallet.addSegwitPub("test");
        Map<Integer, HDAccountAddress> receive = rows.get(EXTERNAL_BIP49_PATH);
        String first = receive.remove(0).getAddress();
        wallet.supplyEnoughKeys(true);
        assertEquals(first, receive.get(0).getAddress());
        receive.clear();
        wallet.supplyEnoughKeys(true);
        assertTrue(receive.isEmpty());
        wallet.addSegwitPub("test");
        assertEquals(first, receive.get(0).getAddress());
    }

    @Test public void matchingLastIssuedAddressCannotHideConflictingBranches() throws Exception {
        account().addSegwitPub("test");
        issued = issuedReceiving = 1;
        DeterministicKey wrongReceive = root.deriveSoftened(2);
        DeterministicKey wrongChange = root.deriveSoftened(3);
        external = wrongReceive.getPubKeyExtended();
        internal = wrongChange.getPubKeyExtended();
        for (PathType path : new PathType[]{EXTERNAL_BIP49_PATH, INTERNAL_BIP49_PATH}) {
            DeterministicKey wrong = path.isExternal() ? wrongReceive : wrongChange;
            rows.get(path).put(1, new HDAccountAddress(wrong.deriveSoftened(1).getPubKey(), path, 1, true, 1));
            rows.get(path).remove(2);
        }
        for (boolean hasSeed : new boolean[]{false, true}) {
            hot = hasSeed;
            HDAccount wallet = account();
            wallet.supplyEnoughKeys(true);
            for (PathType path : new PathType[]{EXTERNAL_BIP49_PATH, INTERNAL_BIP49_PATH}) {
                assertNull(rows.get(path).get(2));
                assertNull(rows.get(path).get(100));
            }
            assertChangeUnavailable(wallet);
        }
    }

    @Test public void misplacedAddressesBlockTheWholeBatchUntilTheIndexIsCorrected() {
        HDAccount wallet = account();
        wallet.addSegwitPub("test");
        issued = 0;
        PathType[] paths = {EXTERNAL_BIP49_PATH, INTERNAL_BIP49_PATH};
        for (PathType path : paths) {
            Map<Integer, HDAccountAddress> branch = rows.get(path);
            branch.remove(1);
            branch.put(101, new HDAccountAddress(branch.remove(2).getPub(), path, 101, true, 1));
        }
        assertTrue(wallet.requestNewReceivingAddress(EXTERNAL_BIP49_PATH));
        wallet.addSegwitPub("test");
        for (PathType path : paths) {
            Map<Integer, HDAccountAddress> branch = rows.get(path);
            assertNull(branch.get(1));
            assertNull(branch.get(2));
            assertNull(branch.get(100));
            branch.put(2, new HDAccountAddress(branch.remove(101).getPub(), path, 2, true, 1));
        }
        wallet.supplyEnoughKeys(false);
        assertTrue(wallet.hasCompleteSegwitAddresses());
        for (PathType path : paths) assertFalse(rows.get(path).get(1).isSyncedComplete());
    }

    @Test public void correctAddressWithMismatchedPubKeyCannotEnableSegwit() throws Exception {
        HDAccount account = account();
        account.addSegwitPub("test");
        assertTrue(account.hasCompleteSegwitAddresses());
        for (PathType path : new PathType[]{EXTERNAL_BIP49_PATH, INTERNAL_BIP49_PATH}) {
            Map<Integer, HDAccountAddress> branch = rows.get(path);
            HDAccountAddress original = branch.get(0);
            branch.put(0, new HDAccountAddress(original.getAddress(), branch.get(1).getPub(),
                    path, 0, false, true, 1));
            assertFalse(account.hasCompleteSegwitAddresses());
            account.addSegwitPub("test");
            assertFalse(account.hasCompleteSegwitAddresses());
            if (path == INTERNAL_BIP49_PATH) assertChangeUnavailable(account);
            branch.put(0, original);
            assertTrue(account.hasCompleteSegwitAddresses());
        }
    }

    @Test public void roundedChangeStillRequiresAVerifiedAddress() throws Exception {
        account().addSegwitPub("test");
        Map<Integer, HDAccountAddress> change = rows.get(INTERNAL_BIP49_PATH);
        HDAccountAddress valid = change.get(0);
        HDAccountAddress mismatched = new HDAccountAddress(valid.getAddress(), change.get(1).getPub(),
                INTERNAL_BIP49_PATH, 0, false, true, 1);
        for (boolean monitored : new boolean[]{false, true}) {
            hot = !monitored;
            HDAccount wallet = account();
            change.put(0, valid);
            // At 4.2 sat/vB the rounded fee leaves 547 sat, just above the change threshold.
            Tx payment = wallet.newTx(recipient, 98500L, true, 4200L, monitored);
            assertEquals(547, payment.amountSentToAddress(valid.getAddress()));
            change.put(0, mismatched);
            assertRoundedChangeRejected(wallet);
            change.remove(0);
            assertRoundedChangeRejected(wallet);

            // One more satoshi to the recipient leaves no spendable change.
            Tx noChange = wallet.newTx(recipient, 98501L, true, 4200L, monitored);
            assertEquals(1, noChange.getOuts().size());
            assertEquals(98501, noChange.amountSentToAddress(recipient));
        }
    }

    private void assertRoundedChangeRejected(HDAccount wallet) throws Exception {
        try {
            wallet.newTx(recipient, 98500L, true, 4200L, !wallet.hasPrivKey());
            fail("An unavailable change address must not turn 547 sat into an extra fee");
        } catch (TxBuilderException e) {
            assertEquals(TxBuilderException.TxBuilderErrorType.TxCannotCalculate, e.type);
        }
    }

    @Test public void monitoredAccountNeedsBothReceivingAndChangeAddresses() throws Exception {
        account().addSegwitPub("test");
        hot = false;
        HDAccount monitored = account();
        assertTrue(monitored.hasCompleteSegwitAddresses());
        assertFalse(monitored.isLegacyMonitoredAccount());
        rows.get(INTERNAL_BIP49_PATH).clear();
        assertFalse(monitored.hasCompleteSegwitAddresses());
        assertFalse(monitored.isLegacyMonitoredAccount());
        assertChangeUnavailable(monitored);
    }

    @Test public void mismatchedStoredBranchCannotBeReplacedOnRetry() {
        internal = external;
        HDAccount account = account();
        account.addSegwitPub("test");
        assertFalse(account.hasCompleteSegwitAddresses());
        assertTrue(rows.get(INTERNAL_BIP49_PATH).isEmpty());
        assertTrue(rows.get(EXTERNAL_BIP49_PATH).isEmpty());
    }

    @Test public void onlyLegacyWatchOnlyAccountsFallBackAndSweepsDoNotNeedChange() throws Exception {
        HDAccountAddress legacy = new HDAccountAddress(regular.deriveSoftened(0).getPubKey(), INTERNAL_ROOT_PATH, 0, true, 1);
        rows.get(INTERNAL_ROOT_PATH).put(0, legacy);
        internal = null;
        hot = false;
        assertFalse(account().isLegacyMonitoredAccount());
        assertChangeUnavailable(account()); // Only the external BIP49 public key is present.
        external = null;
        assertTrue(account().isLegacyMonitoredAccount());
        assertEquals(47730, account().newTx(recipient, 50000L, true, 10000L, true)
                .amountSentToAddress(legacy.getAddress()));
        hot = true;
        assertFalse(account().isLegacyMonitoredAccount());
        assertChangeUnavailable(account());
    }

    @Test public void missingSegwitKeysCannotRedirectChangeToAnUnverifiedAddress() throws Exception {
        hot = false;
        internal = external = null;
        byte[] pub = regular.deriveSoftened(0).getPubKey();
        Map<Integer, HDAccountAddress> legacy = rows.get(INTERNAL_ROOT_PATH);
        legacy.put(0, new HDAccountAddress(recipient, pub, INTERNAL_ROOT_PATH, 0, false, true, 1));
        Map<Integer, HDAccountAddress> segwit = rows.get(INTERNAL_BIP49_PATH);
        segwit.put(0, new HDAccountAddress(root.deriveSoftened(1).deriveSoftened(0).getPubKey(),
                INTERNAL_BIP49_PATH, 0, true, 1));
        assertFalse(account().isLegacyMonitoredAccount());
        assertChangeUnavailable(account());
        segwit.clear();
        assertChangeUnavailable(account());
        legacy.put(0, new HDAccountAddress(root.getPubKey(), INTERNAL_ROOT_PATH, 0, true, 1));
        assertChangeUnavailable(account());
        legacy.put(0, new HDAccountAddress(pub, INTERNAL_ROOT_PATH, 0, true, 1));
        segwit.put(0, new HDAccountAddress(root.getPubKey(), INTERNAL_BIP49_PATH, 0, true, 1));
        assertChangeUnavailable(account());
        segwit.clear();
        for (byte[] invalid : new byte[][]{null, new byte[64], new byte[65], root.getPubKeyExtended()}) {
            regularPub = invalid;
            assertChangeUnavailable(account());
        }
    }

    private void assertChangeUnavailable(HDAccount account) throws Exception {
        try {
            if (account.hasPrivKey()) {
                account.newTx(recipient, 50000L, true, "test", 10000L);
            } else {
                account.newTx(recipient, 50000L, true, 10000L, true);
            }
            fail("Required change is unavailable");
        } catch (TxBuilderException e) {
            assertEquals(TxBuilderException.TxBuilderErrorType.TxCannotCalculate, e.type);
        }
        Tx exact = account.newTx(recipient, 97730L, true, 10000L, !account.hasPrivKey());
        assertEquals(1, exact.getOuts().size());
        assertEquals(97730, exact.amountSentToAddress(recipient));
        Tx sweep = account.newTx(recipient, 100000L, true, 10000L, !account.hasPrivKey());
        assertEquals(1, sweep.getOuts().size());
        assertEquals(98070, sweep.amountSentToAddress(recipient));
    }
}
