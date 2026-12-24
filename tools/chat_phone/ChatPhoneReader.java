import android.content.ContentResolver;
import android.content.AttributionSource;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.IBinder;
import android.os.Bundle;
import org.json.JSONArray;
import org.json.JSONObject;

/** Read-only shell-UID provider bridge. No app install, UI, grants or read receipts. */
public final class ChatPhoneReader {
    private static JSONArray query(String uri, String[] columns, String where) throws Exception {
        JSONArray rows = new JSONArray();
        Uri target = Uri.parse(uri);
        Object manager = Class.forName("android.app.ActivityManager").getMethod("getService").invoke(null);
        Class<?> managerType = Class.forName("android.app.IActivityManager");
        IBinder token = new Binder();
        Object holder = managerType.getMethod("getContentProviderExternal", String.class, int.class, IBinder.class, String.class)
            .invoke(manager, target.getAuthority(), 0, token, "chat-people-read");
        if (holder == null) throw new IllegalStateException("Provider unavailable");
        Object provider = holder.getClass().getField("provider").get(holder);
        AttributionSource source = new AttributionSource.Builder(android.os.Process.myUid()).setPackageName("com.android.shell").build();
        Bundle args = new Bundle();
        if (where != null) args.putString(ContentResolver.QUERY_ARG_SQL_SELECTION, where);
        try (Cursor cursor = (Cursor) Class.forName("android.content.IContentProvider")
                .getMethod("query", AttributionSource.class, Uri.class, String[].class, Bundle.class,
                           Class.forName("android.os.ICancellationSignal"))
                .invoke(provider, source, target, columns, args, null)) {
            if (cursor == null) throw new IllegalStateException("Provider returned no cursor");
            while (cursor.moveToNext()) {
                JSONObject row = new JSONObject();
                for (int i = 0; i < cursor.getColumnCount(); i++) {
                    if (cursor.getType(i) == Cursor.FIELD_TYPE_BLOB) continue;
                    row.put(cursor.getColumnName(i), cursor.isNull(i) ? JSONObject.NULL : cursor.getString(i));
                }
                rows.put(row);
            }
        } finally {
            managerType.getMethod("removeContentProviderExternal", String.class, IBinder.class)
                .invoke(manager, target.getAuthority(), token);
        }
        return rows;
    }
    public static void main(String[] args) {
        try {
            if (args.length != 1 || !(args[0].equals("snapshot") || args[0].equals("probe")))
                throw new IllegalArgumentException();
            boolean probe = args[0].equals("probe");
            String where = probe ? "_id=-1" : null;
            JSONObject result = new JSONObject();
            result.put("sms", query("content://sms", new String[]{"_id","thread_id","address","date","type","body"}, where));
            JSONArray mms = query("content://mms", new String[]{"_id","thread_id","date","msg_box","m_type","sub"}, where);
            for (int i = 0; i < mms.length(); i++) {
                JSONObject row = mms.getJSONObject(i);
                String id = row.getString("_id");
                if (!id.matches("[0-9]+")) throw new IllegalStateException();
                row.put("addresses", query("content://mms/" + id + "/addr", new String[]{"address","type"}, null));
                row.put("parts", query("content://mms/part", new String[]{"_id","ct","text","name","cl"}, "mid=" + id));
            }
            result.put("mms", mms);
            System.out.println(result.toString());
        } catch (Throwable error) {
            // Provider errors can include personal SQL/data: never print them.
            while (error.getCause() != null) error = error.getCause();
            System.err.println("Phone provider read failed: " + error.getClass().getSimpleName());
            System.exit(2);
        }
    }
}
