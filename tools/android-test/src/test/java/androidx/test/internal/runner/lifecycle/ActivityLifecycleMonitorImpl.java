package androidx.test.internal.runner.lifecycle;
import androidx.test.runner.lifecycle.*; import java.util.*;
public final class ActivityLifecycleMonitorImpl implements ActivityLifecycleMonitor { private final List<ActivityLifecycleCallback> cs = new ArrayList<>(); private final Map<android.app.Activity, Stage> m = new IdentityHashMap<>();
 public void addLifecycleCallback(ActivityLifecycleCallback c) { cs.add(c); } public void removeLifecycleCallback(ActivityLifecycleCallback c) { cs.remove(c); } public Stage getLifecycleStageOf(android.app.Activity a) { return m.get(a); }
 public Collection<android.app.Activity> getActivitiesInStage(Stage s) { List<android.app.Activity> r = new ArrayList<>(); m.forEach((a, t) -> { if (t == s) r.add(a); }); return r; }
 public void signalLifecycleChange(Stage s, android.app.Activity a) { if (s == Stage.DESTROYED) m.remove(a); else m.put(a, s); for (ActivityLifecycleCallback c : new ArrayList<>(cs)) c.onActivityLifecycleChanged(a, s); } }
