package net.bither.bitherj.net;

import org.junit.Test;

import java.lang.reflect.Field;
import java.util.TimerTask;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

public class AbstractTimeoutHandlerTest {
    private static class Handler extends AbstractTimeoutHandler {
        final CountDownLatch fired = new CountDownLatch(1);

        @Override protected void timeoutOccurred() { fired.countDown(); }
    }

    private static TimerTask scheduledTask(Handler handler) throws Exception {
        Field field = AbstractTimeoutHandler.class.getDeclaredField("timeoutTask");
        field.setAccessible(true);
        return (TimerTask) field.get(handler);
    }

    // Hold the cancelled task as Timer can, without relying on when the GC runs.
    private static void assertReleased(TimerTask task, Handler handler) throws Exception {
        assertNotNull(task);
        assertFalse("Task was still scheduled", task.cancel());
        for (Field field : task.getClass().getDeclaredFields()) {
            field.setAccessible(true);
            assertNotSame("Cancelled task retained the handler", handler, field.get(task));
        }
    }

    @Test public void resettingAndDisablingReleaseQueuedTimeouts() throws Exception {
        Handler handler = new Handler();
        try {
            handler.setSocketTimeout(60000);
            TimerTask initial = scheduledTask(handler);
            handler.resetTimeout();
            TimerTask replacement = scheduledTask(handler);
            assertNotSame(initial, replacement);
            assertReleased(initial, handler);

            handler.setTimeoutEnabled(false);
            assertReleased(replacement, handler);
            handler.setTimeoutEnabled(true);
            TimerTask resumed = scheduledTask(handler);
            handler.setSocketTimeout(0);
            assertReleased(resumed, handler);
            assertEquals(1, handler.fired.getCount());
        } finally {
            handler.setTimeoutEnabled(false);
        }
    }

    @Test public void reEnablingStillFiresTheConfiguredTimeout() throws Exception {
        Handler handler = new Handler();
        try {
            handler.setTimeoutEnabled(false);
            handler.setSocketTimeout(10);
            assertNull(scheduledTask(handler));
            handler.setTimeoutEnabled(true);
            assertTrue(handler.fired.await(3, TimeUnit.SECONDS));
        } finally {
            handler.setTimeoutEnabled(false);
        }
    }
}
