import {
  ApiError,
  audit,
  json,
  readJson,
  requireActor,
  serve,
} from "../_shared/http.ts";

const ALL_ROLES = ["user", "vip", "moderator", "owner", "admin2", "kody"] as const;
const STAFF_ROLES = ["moderator", "owner", "admin2"] as const;
const HISTORY_LIMIT = 50;

function isStaff(role: string): boolean {
  return (STAFF_ROLES as readonly string[]).includes(role);
}

Deno.serve((request) => serve(request, async (req) => {
  const actor = await requireActor(req, [...ALL_ROLES]);
  const body = await readJson(req, 1_000_000);
  const action = body.action;
  const { service, profile } = actor;

  if (action === "load") {
    const [userData, comments, likeCount, liked, announcement] = await Promise.all([
      service.from("user_data").select("history,notepad").eq("user_id", profile.id).maybeSingle(),
      service.from("community_comments").select("id,user_id,author_name,body,created_at").is("deleted_at", null).order("created_at", { ascending: false }).limit(100),
      service.from("community_likes").select("user_id", { count: "exact", head: true }),
      service.from("community_likes").select("user_id").eq("user_id", profile.id).maybeSingle(),
      service.from("announcements").select("content").eq("id", 1).maybeSingle(),
    ]);
    for (const result of [userData, comments, likeCount, liked, announcement]) {
      if (result.error) throw result.error;
    }

    let staffMessages: unknown[] = [];
    let supportThreads: unknown[] = [];
    if (isStaff(profile.role)) {
      const { data, error } = await service.from("staff_messages")
        .select("id,author_name,author_role,body,created_at")
        .order("created_at", { ascending: true })
        .limit(200);
      if (error) throw error;
      staffMessages = data || [];
      const { data: threads, error: threadsError } = await service.from("support_threads")
        .select("id,user_id,status,created_at,updated_at,support_messages(id,author_id,author_name,author_role,body,created_at)")
        .eq("status", "open")
        .order("updated_at", { ascending: false })
        .limit(100);
      if (threadsError) throw threadsError;
      supportThreads = threads || [];
    } else {
      const { data: threads, error: threadsError } = await service.from("support_threads")
        .select("id,user_id,status,created_at,updated_at,support_messages(id,author_id,author_name,author_role,body,created_at)")
        .eq("user_id", profile.id)
        .order("updated_at", { ascending: false })
        .limit(100);
      if (threadsError) throw threadsError;
      supportThreads = threads || [];
    }

    return json({
      userData: userData.data || { history: [], notepad: "" },
      comments: comments.data || [],
      likeCount: likeCount.count || 0,
      liked: Boolean(liked.data),
      announcement: announcement.data?.content || "",
      staffMessages,
      supportThreads,
    });
  }

  if (action === "save_user_data") {
    if (!Array.isArray(body.history) || body.history.length > HISTORY_LIMIT) {
      throw new ApiError(400, "invalid_history");
    }
    const history = body.history.map((entry) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new ApiError(400, "invalid_history");
      }
      const item = entry as Record<string, unknown>;
      if (
        typeof item.id !== "string" || item.id.length > 64 ||
        ![1, 2, 3].includes(Number(item.protocol)) ||
        !["encode", "decode"].includes(String(item.mode)) ||
        typeof item.source !== "string" || item.source.length > 1000 ||
        typeof item.output !== "string" || item.output.length > 10000 ||
        !Number.isFinite(Number(item.createdAt))
      ) {
        throw new ApiError(400, "invalid_history");
      }
      return {
        id: item.id,
        protocol: Number(item.protocol),
        mode: item.mode,
        source: item.source,
        output: item.output,
        createdAt: Number(item.createdAt),
      };
    });
    const notepad = typeof body.notepad === "string" ? body.notepad : "";
    if (notepad.length > 5000) throw new ApiError(400, "notepad_too_long");
    const { error } = await service.from("user_data").upsert({
      user_id: profile.id,
      history,
      notepad,
      updated_at: new Date().toISOString(),
    });
    if (error) throw error;
    return json({ ok: true });
  }

  if (action === "add_comment") {
    const comment = typeof body.text === "string" ? body.text.trim() : "";
    if ([...comment].length < 1 || [...comment].length > 500) throw new ApiError(400, "invalid_comment");
    const { data, error } = await service.from("community_comments")
      .insert({ user_id: profile.id, author_name: profile.display_name, body: comment })
      .select("id,user_id,author_name,body,created_at")
      .single();
    if (error) throw error;
    return json({ comment: data }, 201);
  }

  if (action === "toggle_like") {
    const { data, error } = await service.rpc("toggle_community_like", { p_user_id: profile.id });
    if (error) throw error;
    const { count, error: countError } = await service.from("community_likes")
      .select("user_id", { count: "exact", head: true });
    if (countError) throw countError;
    return json({ liked: data === true, likeCount: count || 0 });
  }

  if (action === "delete_comment") {
    if (!isStaff(profile.role)) throw new ApiError(403, "forbidden");
    const commentId = typeof body.commentId === "string" ? body.commentId : "";
    const { data, error } = await service.from("community_comments")
      .update({ deleted_at: new Date().toISOString() })
      .eq("id", commentId)
      .is("deleted_at", null)
      .select("id,user_id,author_name,body,created_at")
      .maybeSingle();
    if (error) throw error;
    if (!data) throw new ApiError(404, "comment_not_found");
    await audit(service, profile, "community.comment_deleted", undefined, {
      comment_id: data.id,
      author_id: data.user_id,
    });
    return json({ ok: true });
  }

  if (action === "create_support_thread") {
    const text = typeof body.text === "string" ? body.text.trim() : "";
    if ([...text].length < 1 || [...text].length > 4000) throw new ApiError(400, "invalid_support_message");
    const { data: thread, error: threadError } = await service.from("support_threads")
      .insert({ user_id: profile.id })
      .select("id")
      .single();
    if (threadError) throw threadError;
    const { error } = await service.from("support_messages").insert({
      thread_id: thread.id,
      author_id: profile.id,
      author_name: profile.display_name,
      author_role: profile.role,
      body: text,
    });
    if (error) throw error;
    return json({ ok: true, threadId: thread.id }, 201);
  }

  if (action === "reply_support_thread") {
    if (!isStaff(profile.role)) throw new ApiError(403, "forbidden");
    const threadId = typeof body.threadId === "string" ? body.threadId : "";
    const text = typeof body.text === "string" ? body.text.trim() : "";
    if (!threadId || [...text].length < 1 || [...text].length > 4000) throw new ApiError(400, "invalid_support_message");
    const { data: thread, error: threadError } = await service.from("support_threads")
      .select("id,user_id")
      .eq("id", threadId)
      .eq("status", "open")
      .maybeSingle();
    if (threadError) throw threadError;
    if (!thread) throw new ApiError(404, "support_thread_not_found");
    const { error } = await service.from("support_messages").insert({
      thread_id: thread.id,
      author_id: profile.id,
      author_name: profile.display_name,
      author_role: profile.role,
      body: text,
    });
    if (error) throw error;
    const { error: updateError } = await service.from("support_threads")
      .update({ updated_at: new Date().toISOString() })
      .eq("id", thread.id);
    if (updateError) throw updateError;
    await audit(service, profile, "support.thread_replied", undefined, { thread_id: thread.id });
    return json({ ok: true });
  }

  if (action === "send_staff_message") {
    if (!isStaff(profile.role)) throw new ApiError(403, "forbidden");
    const text = typeof body.text === "string" ? body.text.trim() : "";
    if ([...text].length < 1 || [...text].length > 2000) throw new ApiError(400, "invalid_staff_message");
    const { data, error } = await service.from("staff_messages")
      .insert({
        author_id: profile.id,
        author_name: profile.display_name,
        author_role: profile.role,
        body: text,
      })
      .select("id,author_name,author_role,body,created_at")
      .single();
    if (error) throw error;
    await audit(service, profile, "staff.message_sent", undefined, { message_id: data.id });
    return json({ message: data }, 201);
  }

  throw new ApiError(400, "unsupported_action");
}));
