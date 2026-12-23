package net.bither.bitherj.core;

import net.bither.bitherj.core.AbstractHD.PathType;
import net.bither.bitherj.core.HDAccount.HDAccountAddress;
import net.bither.bitherj.crypto.hd.DeterministicKey;
import net.bither.bitherj.crypto.hd.HDKeyDerivation;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IAddressProvider;
import net.bither.bitherj.db.IHDAccountAddressProvider;
import net.bither.bitherj.db.IHDAccountProvider;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import static net.bither.bitherj.core.AbstractHD.PathType.*;
import static org.junit.Assert.*;

public class MonitoredHDAccountRepairTest {
    private final IHDAccountProvider accounts = AbstractDb.hdAccountProvider;
    private final IHDAccountAddressProvider addresses = AbstractDb.hdAccountAddressProvider;
    private final IAddressProvider ordinary = AbstractDb.addressProvider;
    private final Map<PathType, Map<Integer, HDAccountAddress>> rows = new EnumMap<>(PathType.class);
    private final Map<PathType, byte[]> pubs = new EnumMap<>(PathType.class);
    private final DeterministicKey master = HDKeyDerivation.createMasterPrivateKey(new byte[32]);
    private final DeterministicKey regular = master.deriveHardened(44).deriveHardened(0).deriveHardened(0).getPubOnly();
    private final DeterministicKey segwit = master.deriveHardened(49).deriveHardened(0).deriveHardened(0).getPubOnly();
    private String firstAddress;
    private int batches, stopBefore;
    private boolean hot, readFailure;

    private static class InterruptedImport extends RuntimeException {}

    @Before public void setUp() {
        for (PathType path : PathType.values()) rows.put(path, new HashMap<>());
        Object db = Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{IHDAccountProvider.class, IHDAccountAddressProvider.class, IAddressProvider.class},
                (proxy, method, args) -> {
            switch (method.getName()) {
                case "isPubExist": return firstAddress != null;
                case "addMonitoredHDAccount":
                    firstAddress = (String) args[0];
                    pubs.put(EXTERNAL_ROOT_PATH, ((byte[]) args[2]).clone());
                    pubs.put(INTERNAL_ROOT_PATH, ((byte[]) args[3]).clone());
                    return 1;
                case "addHDAccountSegwitPub":
                    pubs.put(EXTERNAL_BIP49_PATH, ((byte[]) args[1]).clone());
                    pubs.put(INTERNAL_BIP49_PATH, ((byte[]) args[2]).clone());
                    return null;
                case "addAddress":
                    if (++batches == stopBefore) throw new InterruptedImport();
                    for (Object item : (List<?>) args[0]) {
                        HDAccountAddress a = (HDAccountAddress) item;
                        assertEquals(1, a.getHdAccountId());
                        assertNull(rows.get(a.getPathType()).put(a.getIndex(), a));
                    }
                    return null;
                case "hdAccountIsXRandom": return false;
                case "hasMnemonicSeed": return hot;
                case "getAddressAddMode": return Address.AddMode.Other;
                case "getHDFirstAddress": return firstAddress;
                case "getExternalPub": return pub(EXTERNAL_ROOT_PATH);
                case "getInternalPub": return pub(INTERNAL_ROOT_PATH);
                case "getSegwitExternalPub": return pub(EXTERNAL_BIP49_PATH);
                case "getSegwitInternalPub": return pub(INTERNAL_BIP49_PATH);
                case "issuedIndex": return -1;
                case "addressForPath": return rows.get(args[1]).get(args[2]);
                case "allGeneratedAddressCount":
                    if (readFailure) throw new IllegalStateException("read failed");
                    return rows.get(args[1]).size();
                case "getBelongAccountAddresses":
                    HashSet<String> existing = new HashSet<>();
                    for (Map<Integer, HDAccountAddress> branch : rows.values())
                        for (HDAccountAddress row : branch.values())
                            if (((List<?>) args[0]).contains(row.getAddress())) existing.add(row.getAddress());
                    return existing;
                default: throw new AssertionError(method);
            }
        });
        AbstractDb.hdAccountProvider = (IHDAccountProvider) db;
        AbstractDb.hdAccountAddressProvider = (IHDAccountAddressProvider) db;
        AbstractDb.addressProvider = (IAddressProvider) db;
    }

    @After public void tearDown() {
        AbstractDb.hdAccountProvider = accounts;
        AbstractDb.hdAccountAddressProvider = addresses;
        AbstractDb.addressProvider = ordinary;
    }

    private byte[] pub(PathType path) {
        return pubs.get(path) == null ? null : pubs.get(path).clone();
    }

    private HDAccount reopenAfterInterrupt(int batch) throws Exception {
        stopBefore = batch;
        try {
            new HDAccount(regular.getPubKeyExtended(), segwit.getPubKeyExtended(), false, false, null);
            throw new AssertionError("Expected interruption before batch " + batch);
        } catch (InterruptedImport expected) {
            return new HDAccount(1) { @Override public void updateBalance() {} };
        }
    }

    @Test public void verifiedRescanRestoresBothBranchesOnceForHistoryScan() throws Exception {
        HDAccount account = reopenAfterInterrupt(3);
        assertTrue(account.needsMonitoredSegwitRepair());
        HDAccountAddress original = rows.get(EXTERNAL_ROOT_PATH).get(0);
        assertTrue(account.repairMonitoredSegwitAddresses(
                DeterministicKey.deserializeB58(regular.serializePubB58()),
                DeterministicKey.deserializeB58(segwit.serializePubB58())));
        assertSame(original, rows.get(EXTERNAL_ROOT_PATH).get(0));
        assertFalse(account.needsMonitoredSegwitRepair());
        for (PathType path : new PathType[]{EXTERNAL_BIP49_PATH, INTERNAL_BIP49_PATH}) {
            assertEquals(100, rows.get(path).size());
            DeterministicKey branch = segwit.deriveSoftened(path.isExternal() ? 0 : 1);
            for (HDAccountAddress row : rows.get(path).values()) {
                assertEquals(branch.deriveSoftened(row.getIndex()).toSegwitAddress(), row.getAddress());
                assertFalse(row.isSyncedComplete());
                assertFalse(row.isIssued());
            }
        }
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(4, batches);
    }

    @Test public void missingChangeDoesNotReplaceReceivingAddresses() throws Exception {
        HDAccount account = reopenAfterInterrupt(4);
        HDAccountAddress first = rows.get(EXTERNAL_BIP49_PATH).get(0);
        first.setSyncedComplete(true);
        assertTrue(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertSame(first, rows.get(EXTERNAL_BIP49_PATH).get(0));
        assertTrue(first.isSyncedComplete());
        assertEquals(100, rows.get(INTERNAL_BIP49_PATH).size());
    }

    @Test public void interruptedBeforeFirstAddressRestoresAllBatchesTogether() throws Exception {
        HDAccount account = reopenAfterInterrupt(1);
        assertTrue(account.repairMonitoredSegwitAddresses(regular, segwit));
        for (PathType path : PathType.values()) assertEquals(100, rows.get(path).size());
        assertEquals(2, batches);
    }

    @Test public void wrongAccountOrConflictingChangeKeyWritesNothing() throws Exception {
        HDAccount account = reopenAfterInterrupt(3);
        DeterministicKey different = master.deriveHardened(1).getPubOnly();
        assertFalse(account.repairMonitoredSegwitAddresses(different, segwit));
        assertFalse(account.repairMonitoredSegwitAddresses(regular, different));
        assertFalse(account.repairMonitoredSegwitAddresses(regular, null));
        pubs.put(INTERNAL_BIP49_PATH, different.getPubKeyExtended());
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(3, batches);
    }

    @Test public void conflictingExistingAddressRejectsTheWholeRepair() throws Exception {
        HDAccount account = reopenAfterInterrupt(3);
        HDAccountAddress conflict = new HDAccountAddress(segwit.deriveSoftened(1).deriveSoftened(18).getPubKey(),
                INTERNAL_BIP49_PATH, 18, true, 1);
        rows.get(INTERNAL_ROOT_PATH).put(150, conflict);
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(3, batches);
        assertTrue(rows.get(EXTERNAL_BIP49_PATH).isEmpty());
        assertTrue(rows.get(INTERNAL_BIP49_PATH).isEmpty());
    }

    @Test public void partialGapInAnExistingAccountKeepsTheOriginalRepairPath() throws Exception {
        HDAccount account = new HDAccount(regular.getPubKeyExtended(), segwit.getPubKeyExtended(), false, false, null);
        assertFalse(account.needsMonitoredSegwitRepair());
        rows.get(EXTERNAL_BIP49_PATH).remove(1);
        assertFalse(account.needsMonitoredSegwitRepair());
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(4, batches);
    }

    @Test public void addressesOutsideLookAheadDoNotMakeAnEmptyBranch() throws Exception {
        HDAccount account = reopenAfterInterrupt(4);
        rows.get(INTERNAL_BIP49_PATH).put(150, new HDAccountAddress(
                segwit.deriveSoftened(1).deriveSoftened(150).getPubKey(), INTERNAL_BIP49_PATH, 150, true, 1));
        assertFalse(account.needsMonitoredSegwitRepair());
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(4, batches);
    }

    @Test public void failedReadOrMissingLegacyKeysDoNotEnableRepair() throws Exception {
        HDAccount account = reopenAfterInterrupt(3);
        readFailure = true;
        assertFalse(account.needsMonitoredSegwitRepair());
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        readFailure = false;
        pubs.remove(EXTERNAL_BIP49_PATH);
        assertFalse(account.needsMonitoredSegwitRepair());
        pubs.remove(INTERNAL_BIP49_PATH);
        assertTrue(account.isLegacyMonitoredAccount());
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(3, batches);
    }

    @Test public void hotAccountStillRequiresTheSeed() throws Exception {
        hot = true;
        HDAccount account = reopenAfterInterrupt(3);
        assertFalse(account.needsMonitoredSegwitRepair());
        assertFalse(account.repairMonitoredSegwitAddresses(regular, segwit));
        assertEquals(3, batches);
    }
}
