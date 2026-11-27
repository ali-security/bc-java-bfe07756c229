package org.bouncycastle.asn1.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1RelativeOID;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

public class RelativeOIDTest
    extends SimpleTest
{
    private static final byte[] req1 = Hex.decode("0D03813403");
    private static final byte[] req2 = Hex.decode("0D082A36FFFFFFDD6311");

    public String getName()
    {
        return "RelativeOID";
    }

    private void recodeCheck(String oid, byte[] enc) throws IOException
    {
        ByteArrayInputStream bIn = new ByteArrayInputStream(enc);
        ASN1InputStream aIn = new ASN1InputStream(bIn);

        ASN1RelativeOID o = new ASN1RelativeOID(oid);
        ASN1RelativeOID encO = (ASN1RelativeOID)aIn.readObject();

        if (!o.equals(encO))
        {
            fail("relative OID didn't match", o, encO);
        }

        byte[] bytes = o.getEncoded(ASN1Encoding.DER);

        if (bytes.length != enc.length)
        {
            fail("failed length test");
        }

        for (int i = 0; i != enc.length; i++)
        {
            if (bytes[i] != enc[i])
            {
                fail("failed comparison test", new String(Hex.encode(enc)), new String(Hex.encode(bytes)));
            }
        }
    }

    private void checkValid(String oid) throws IOException
    {
        ASN1RelativeOID o = new ASN1RelativeOID(oid);
        o = (ASN1RelativeOID)ASN1Primitive.fromByteArray(o.getEncoded());
        if (!o.getId().equals(oid))
        {
            fail("failed relative oid check for " + oid);
        }
    }

    private void checkInvalid(String oid)
    {
        try
        {
            new ASN1RelativeOID(oid);
            fail("failed to catch bad relative oid: " + oid);
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
    }

    private void branchCheck(String stem, String branch)
    {
        String expected = stem + "." + branch;
        String actual = new ASN1RelativeOID(stem).branch(branch).getId();

        if (!expected.equals(actual))
        {
            fail("failed 'branch' check for " + stem + "/" + branch);
        }
    }

    private static byte[] encodeRelativeOid(byte[] contents)
    {
        // DER definite-length encoding of a RELATIVE-OID with the given contents octets
        int length = contents.length;
        int lengthOctets = 0;
        for (int l = length; l != 0; l >>>= 8)
        {
            ++lengthOctets;
        }

        byte[] enc;
        int pos;
        if (length < 0x80)
        {
            enc = new byte[2 + length];
            enc[1] = (byte)length;
            pos = 2;
        }
        else
        {
            enc = new byte[2 + lengthOctets + length];
            enc[1] = (byte)(0x80 | lengthOctets);
            for (int i = lengthOctets; i > 0; --i)
            {
                enc[1 + i] = (byte)length;
                length >>>= 8;
            }
            pos = 2 + lengthOctets;
        }
        enc[0] = 0x0D;
        System.arraycopy(contents, 0, enc, pos, contents.length);
        return enc;
    }

    private static byte[] singleOctetArcs(int contentsLength)
    {
        // contentsLength single-octet subidentifiers
        byte[] contents = new byte[contentsLength];
        for (int i = 0; i < contents.length; i++)
        {
            contents[i] = 0x01;
        }
        return contents;
    }

    private static String repeatedRelativeOid(int count)
    {
        // "1" encodes as a single octet, every further ".1" adds one octet
        StringBuffer sb = new StringBuffer("1");
        for (int i = 1; i < count; i++)
        {
            sb.append(".1");
        }
        return sb.toString();
    }

    private void checkExceededLimit(IOException e)
    {
        isTrue("unexpected cause: " + e.getCause(), e.getCause() instanceof IllegalArgumentException
            && "exceeded relative OID contents length limit".equals(e.getCause().getMessage()));
    }

    private void contentsLengthLimitCheck()
        throws IOException
    {
        // CVE-2025-8885: relative OID contents are limited to 4096 octets
        ASN1RelativeOID maxOid = (ASN1RelativeOID)new ASN1InputStream(encodeRelativeOid(singleOctetArcs(4096))).readObject();
        isTrue("4096 octet relative OID not parsed", maxOid.getEncoded().length == 4 + 4096);

        try
        {
            new ASN1InputStream(encodeRelativeOid(singleOctetArcs(4097))).readObject();
            fail("no exception on 4097 octet relative OID");
        }
        catch (IOException e)
        {
            checkExceededLimit(e);
        }

        try
        {
            ASN1RelativeOID.getInstance(encodeRelativeOid(singleOctetArcs(4097)));
            fail("no exception on 4097 octet relative OID via getInstance");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }

        try
        {
            ASN1RelativeOID.fromContents(singleOctetArcs(4097));
            fail("no exception on 4097 octet relative OID via fromContents");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        byte[] implicitEnc = encodeRelativeOid(singleOctetArcs(4097));
        implicitEnc[0] = (byte)0x80; // [0] IMPLICIT, primitive
        ASN1TaggedObject implicitTagged = (ASN1TaggedObject)ASN1Primitive.fromByteArray(implicitEnc);
        try
        {
            ASN1RelativeOID.getInstance(implicitTagged, false);
            fail("no exception on 4097 octet implicitly tagged relative OID");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        /*
         * A single, huge subidentifier: converting it to its decimal string form used to consume
         * excessive CPU and memory.
         */
        byte[] hugeArc = new byte[64 * 1024];
        for (int i = 0; i < hugeArc.length - 1; i++)
        {
            hugeArc[i] = (byte)0xFF;
        }
        hugeArc[hugeArc.length - 1] = 0x7F;
        try
        {
            new ASN1InputStream(encodeRelativeOid(hugeArc)).readObject();
            fail("no exception on relative OID with huge subidentifier");
        }
        catch (IOException e)
        {
            checkExceededLimit(e);
        }

        isTrue(new ASN1RelativeOID(repeatedRelativeOid(4096)).getEncoded().length == 4 + 4096);
        try
        {
            new ASN1RelativeOID(repeatedRelativeOid(4097));
            fail("no exception on 4097 octet relative OID string");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        StringBuffer longArc = new StringBuffer();
        for (int i = 0; i < 4 * 4096; i++)
        {
            longArc.append('9');
        }
        try
        {
            new ASN1RelativeOID(longArc.toString());
            fail("no exception on over-long relative OID string");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        ASN1RelativeOID stem = new ASN1RelativeOID(repeatedRelativeOid(4095));
        isTrue(stem.branch("1").getEncoded().length == 4 + 4096);
        try
        {
            stem.branch("1.1");
            fail("no exception on 4097 octet relative OID branch");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        try
        {
            new ASN1RelativeOID("1").branch(longArc.toString());
            fail("no exception on over-long relative OID branch");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }
    }

    public void performTest()
        throws IOException
    {
        recodeCheck("180.3", req1);
        recodeCheck("42.54.34359733987.17", req2);

        checkValid("0");
        checkValid("37");
        checkValid("0.1");
        checkValid("1.0");
        checkValid("1.0.2");
        checkValid("1.0.20");
        checkValid("1.0.200");
        checkValid("1.1.127.32512.8323072.2130706432.545460846592.139637976727552.35747322042253312.9151314442816847872");
        checkValid("1.2.123.12345678901.1.1.1");
        checkValid("2.25.196556539987194312349856245628873852187.1");
        checkValid("3.1");
        checkValid("37.196556539987194312349856245628873852187.100");
        checkValid("192.168.1.1");

        checkInvalid("00");
        checkInvalid("0.01");
        checkInvalid("00.1");
        checkInvalid("1.00.2");
        checkInvalid("1.0.02");
        checkInvalid("1.2.00");
        checkInvalid(".1");
        checkInvalid("..1");
        checkInvalid("3..1");
        checkInvalid(".123452");
        checkInvalid("1.");
        checkInvalid("1.345.23.34..234");
        checkInvalid("1.345.23.34.234.");
        checkInvalid(".12.345.77.234");
        checkInvalid(".12.345.77.234.");
        checkInvalid("1.2.3.4.A.5");
        checkInvalid("1,2");

        branchCheck("1.1", "2.2");

        contentsLengthLimitCheck();
    }

    public static void main(String[] args)
    {
        runTest(new RelativeOIDTest());
    }
}
