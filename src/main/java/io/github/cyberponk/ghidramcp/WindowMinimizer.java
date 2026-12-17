package io.github.cyberponk.ghidramcp;

import java.awt.AWTEvent;
import java.awt.Frame;
import java.awt.Toolkit;
import java.awt.event.WindowEvent;

import javax.swing.SwingUtilities;

import ghidra.util.Msg;

/**
 * Keeps a Ghidra started by ghidra-ctl out of the way ({@code GHIDRA_MCP_MINIMIZED=1}): every
 * top-level frame (project window, CodeBrowser, any tool opened later) is minimized the first time
 * it opens, so nothing pops up while an agent works. Dialogs are left alone, since they may need
 * an answer, and a window the user restores stays restored (only newly opened frames are touched).
 */
final class WindowMinimizer {

    private static boolean installed;
    private static volatile boolean stopped;

    private WindowMinimizer() {
    }

    /** Installs the listener once per process; frames already showing are minimized too. */
    static synchronized void install() {
        if (installed) {
            return;
        }
        installed = true;
        Toolkit.getDefaultToolkit().addAWTEventListener(event -> {
            if (!stopped && event.getID() == WindowEvent.WINDOW_OPENED && event.getSource() instanceof Frame) {
                minimize((Frame) event.getSource());
            }
        }, AWTEvent.WINDOW_EVENT_MASK);
        SwingUtilities.invokeLater(() -> {
            for (Frame frame : Frame.getFrames()) {
                if (frame.isShowing()) {
                    minimize(frame);
                }
            }
        });
        Msg.info(WindowMinimizer.class, "GhidraMCP: Ghidra windows start minimized");
    }

    /**
     * Restores and raises every Ghidra window, and stops minimizing new ones: Ghidra is being left
     * to the user (e.g. it could not save everything when the last Claude session ended).
     * Returns the number of windows shown; call on the Swing thread.
     */
    static int showAll() {
        stopped = true;
        int n = 0;
        for (Frame frame : Frame.getFrames()) {
            if (!frame.isDisplayable() || !frame.isVisible()) continue;
            frame.setExtendedState(frame.getExtendedState() & ~Frame.ICONIFIED);
            frame.toFront();
            n++;
        }
        for (java.awt.Window w : java.awt.Window.getWindows()) {
            if (w instanceof java.awt.Dialog && w.isVisible()) {
                w.toFront(); // a dialog waiting for an answer goes on top
            }
        }
        return n;
    }

    private static void minimize(Frame frame) {
        frame.setExtendedState(frame.getExtendedState() | Frame.ICONIFIED);
    }
}
