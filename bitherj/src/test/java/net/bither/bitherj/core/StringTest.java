package net.bither.bitherj.core;

import net.bither.bitherj.qrcode.QRCodeUtil;
import net.bither.bitherj.qrcode.QRCodeTransportPage;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/**
 * Created by nn on 15/1/23.
 */
public class StringTest {
    @Test
    public void rejectNegativePagesAndKeepLegacyTransportContent() {
        String publicKey = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
        assertEquals(publicKey, QRCodeTransportPage.formatQrCodeTransport(publicKey).getContent());
        for (String delimiter : new String[]{"/", ":"}) {
            assertNull(QRCodeTransportPage.formatQrCodeTransport("-1" + delimiter + "0" + delimiter + publicKey));
            QRCodeTransportPage page = QRCodeTransportPage.formatQrCodeTransport("0" + delimiter + "0" + delimiter + publicKey);
            assertEquals(1, page.getSumPage());
            assertEquals(publicKey, page.getContent());
        }
    }

    @Test
    public void rejectPagesWithoutContent() {
        for (String delimiter : new String[]{"/", ":"}) {
            assertNull(QRCodeTransportPage.formatQrCodeTransport("0" + delimiter + "0" + delimiter));
            assertNull(QRCodeTransportPage.formatQrCodeTransport("1" + delimiter + "1" + delimiter));
            assertEquals("A", QRCodeTransportPage.formatQrCodeTransport("1" + delimiter + "1" + delimiter + "A").getContent());
        }
    }

    @Test
    public void rejectOverflowingPageNumbers() {
        for (String delimiter : new String[]{"/", ":"}) {
            assertNull(QRCodeTransportPage.formatQrCodeTransport("2147483647" + delimiter + "0" + delimiter + "ABC"));
            assertNull(QRCodeTransportPage.formatQrCodeTransport("2147483648" + delimiter + "0" + delimiter + "ABC"));
            assertNull(QRCodeTransportPage.formatQrCodeTransport("1" + delimiter + "2147483648" + delimiter + "ABC"));
            assertNull(QRCodeTransportPage.formatQrCodeTransport("2147483648" + delimiter + "2147483648" + delimiter + "ABC"));

            QRCodeTransportPage page = QRCodeTransportPage.formatQrCodeTransport(
                    "2147483646" + delimiter + "2147483646" + delimiter + "ABC");
            assertEquals(Integer.MAX_VALUE, page.getSumPage());
            assertEquals(Integer.MAX_VALUE - 1, page.getCurrentPage());
            assertEquals("ABC", page.getContent());
        }
    }

    @Test
    public void keepUnpagedNumericPublicKeys() {
        String x = "0000000000000000000000000000000000000000000000000000000000000001";
        for (String delimiter : new String[]{"/", ":"}) {
            String content = "02" + x + delimiter + "03" + x;
            QRCodeTransportPage page = QRCodeTransportPage.formatQrCodeTransport(content);
            assertEquals(0, page.getSumPage());
            assertEquals(content, page.getContent());
        }
    }

    @Test
    public void testString() {
        boolean result =
                QRCodeUtil.verifyBitherQRCode("-E0B56EB20152755D3287BEBAAB612BB4049E736A44301729D878D54CA0912DF84F88BBDBE7330CA412FF700991BE8FE1/989A374A3B0F301808654DCD6264F368/01f120397c1017c628");
        if (result) {

        } else {

        }
    }
}
