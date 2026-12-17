package io.github.cyberponk.ghidramcp;

import java.io.File;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * The parts of a CMSIS-SVD file that apply_svd uses: peripherals with their base address, their
 * registers as struct fields (dim arrays, clusters flattened, overlapping alternates dropped) and
 * their interrupts. derivedFrom peripherals share the struct of the one they derive from.
 */
final class Svd {

    static final class Peripheral {
        String name;
        String group = "";
        long base;
        String typeName;
        List<FirmwareTools.Field> fields = new ArrayList<>();
        Map<Integer, String> interrupts = new LinkedHashMap<>();
    }

    String device = "?";
    final List<Peripheral> peripherals = new ArrayList<>();

    private Svd() {
    }

    static Svd parse(File file) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        DocumentBuilder db = dbf.newDocumentBuilder();
        Element device = db.parse(file).getDocumentElement();
        if (!"device".equals(device.getTagName())) {
            throw McpSupport.fail(file + " is not an SVD file (root element <" + device.getTagName() + ">)");
        }
        Svd svd = new Svd();
        svd.device = text(device, "name", "?");
        int deviceBits = (int) number(text(device, "size", "32"));
        Element list = child(device, "peripherals");
        if (list == null) return svd;
        Map<String, Element> byName = new LinkedHashMap<>();
        for (Element pe : children(list, "peripheral")) byName.put(text(pe, "name", ""), pe);
        for (Element pe : children(list, "peripheral")) {
            Peripheral per = new Peripheral();
            per.name = text(pe, "name", "?");
            per.group = text(pe, "groupName", "");
            per.base = number(text(pe, "baseAddress", "0"));
            // the peripheral whose registers this one uses (itself, or what it derives from)
            Element source = pe;
            for (int guard = 0; child(source, "registers") == null && guard < 8; guard++) {
                Element from = byName.get(source.getAttribute("derivedFrom"));
                if (from == null) break;
                source = from;
            }
            String header = text(source, "headerStructName", "");
            per.typeName = !header.isEmpty() ? header : text(source, "name", per.name) + "_Type";
            int bits = (int) number(text(source, "size", String.valueOf(deviceBits)));
            Element regs = child(source, "registers");
            if (regs != null) {
                List<FirmwareTools.Field> raw = new ArrayList<>();
                collect(regs, 0, "", bits, raw);
                per.fields = withoutOverlaps(raw);
            }
            for (Element irq : children(pe, "interrupt")) {
                per.interrupts.put((int) number(text(irq, "value", "-1")), text(irq, "name", "?"));
            }
            per.interrupts.remove(-1);
            svd.peripherals.add(per);
        }
        return svd;
    }

    /** Registers and clusters under parent, at base offset, with a name prefix. */
    private static void collect(Element parent, long base, String prefix, int bits,
            List<FirmwareTools.Field> out) {
        for (Element e : children(parent, null)) {
            boolean cluster = e.getTagName().equals("cluster");
            if (!cluster && !e.getTagName().equals("register")) continue;
            String name = text(e, "name", "?");
            long offset = base + number(text(e, "addressOffset", "0"));
            int myBits = (int) number(text(e, "size", String.valueOf(bits)));
            int dim = (int) number(text(e, "dim", "0"));
            int size = Math.max(1, myBits / 8);
            long inc = number(text(e, "dimIncrement", String.valueOf(size)));
            if (dim > 1 && !cluster && name.contains("[%s]") && inc == size) {
                out.add(new FirmwareTools.Field(offset, name.replace("[%s]", ""), size, dim, comment(e)));
                continue;
            }
            List<String> indices = dim > 1 ? indices(text(e, "dimIndex", ""), dim) : List.of("");
            for (int i = 0; i < indices.size(); i++) {
                String n = dim > 1 ? name.replace("[%s]", indices.get(i)).replace("%s", indices.get(i)) : name;
                long at = offset + i * inc;
                if (cluster) {
                    collect(e, at, prefix + n + "_", myBits, out);
                }
                else {
                    out.add(new FirmwareTools.Field(at, prefix + n, size, 1, comment(e)));
                }
            }
        }
    }

    /** Fields in offset order; one overlapping an earlier field is dropped and named in its comment. */
    private static List<FirmwareTools.Field> withoutOverlaps(List<FirmwareTools.Field> raw) {
        raw.sort(Comparator.comparingLong(f -> f.offset));
        List<FirmwareTools.Field> out = new ArrayList<>();
        for (FirmwareTools.Field f : raw) {
            FirmwareTools.Field last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last != null && f.offset < last.offset + (long) last.size * last.count) {
                String c = (last.comment == null ? "" : last.comment + "; ") + "alternate: " + f.name;
                out.set(out.size() - 1, new FirmwareTools.Field(last.offset, last.name, last.size,
                    last.count, c.length() > 300 ? c.substring(0, 300) : c));
                continue;
            }
            out.add(f);
        }
        return out;
    }

    /** Short description plus bit fields, e.g. "Status register; TXE[7] TC[6] DIV[15:4]". */
    private static String comment(Element reg) {
        String desc = text(reg, "description", "").replaceAll("\\s+", " ").trim();
        if (desc.length() > 60) desc = desc.substring(0, 57) + "...";
        List<long[]> bits = new ArrayList<>();
        List<String> names = new ArrayList<>();
        Element fields = child(reg, "fields");
        if (fields != null) {
            for (Element f : children(fields, "field")) {
                long lsb, msb;
                String range = text(f, "bitRange", "");
                if (!text(f, "bitOffset", "").isEmpty()) {
                    lsb = number(text(f, "bitOffset", "0"));
                    msb = lsb + number(text(f, "bitWidth", "1")) - 1;
                }
                else if (range.matches("\\[\\d+:\\d+\\]")) {
                    String[] mm = range.substring(1, range.length() - 1).split(":");
                    msb = Long.parseLong(mm[0]);
                    lsb = Long.parseLong(mm[1]);
                }
                else {
                    lsb = number(text(f, "lsb", "0"));
                    msb = number(text(f, "msb", String.valueOf(lsb)));
                }
                bits.add(new long[] { msb, lsb, names.size() });
                names.add(text(f, "name", "?"));
            }
        }
        bits.sort((x, y) -> Long.compare(y[1], x[1]));
        StringBuilder sb = new StringBuilder(desc);
        if (!bits.isEmpty() && sb.length() > 0) sb.append("; ");
        for (long[] b : bits) {
            String item = names.get((int) b[2]) + "[" + b[0] + (b[0] == b[1] ? "" : ":" + b[1]) + "]";
            if (sb.length() + item.length() > 250) {
                sb.append("...");
                break;
            }
            if (sb.length() > 0 && !sb.toString().endsWith("; ")) sb.append(' ');
            sb.append(item);
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    /** dimIndex "0-7", "A-D" or "A,B,C"; default 0..dim-1. */
    static List<String> indices(String spec, int dim) {
        List<String> out = new ArrayList<>();
        String s = spec.trim();
        if (s.matches("\\d+-\\d+")) {
            String[] ab = s.split("-");
            for (long i = Long.parseLong(ab[0]); i <= Long.parseLong(ab[1]); i++) out.add(String.valueOf(i));
        }
        else if (s.matches("[A-Za-z]-[A-Za-z]")) {
            for (char c = s.charAt(0); c <= s.charAt(2); c++) out.add(String.valueOf(c));
        }
        else if (!s.isEmpty()) {
            for (String part : s.split(",")) out.add(part.trim());
        }
        if (out.size() != dim) {
            out.clear();
            for (int i = 0; i < dim; i++) out.add(String.valueOf(i));
        }
        return out;
    }

    /** SVD numbers: decimal, 0x hex, #binary. */
    static long number(String text) {
        String t = text.trim().toLowerCase();
        if (t.isEmpty()) return 0;
        try {
            if (t.startsWith("0x")) return Long.parseUnsignedLong(t.substring(2), 16);
            if (t.startsWith("#")) return Long.parseLong(t.substring(1).replace('x', '0'), 2);
            return Long.parseLong(t);
        }
        catch (NumberFormatException e) {
            return 0;
        }
    }

    private static Element child(Element e, String tag) {
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element && ((Element) n).getTagName().equals(tag)) return (Element) n;
        }
        return null;
    }

    private static List<Element> children(Element e, String tag) {
        List<Element> out = new ArrayList<>();
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element && (tag == null || ((Element) n).getTagName().equals(tag))) {
                out.add((Element) n);
            }
        }
        return out;
    }

    private static String text(Element e, String tag, String def) {
        Element c = child(e, tag);
        return c == null ? def : c.getTextContent().trim();
    }
}
