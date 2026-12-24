
import {
  AuditLogEvent,
  Events,
  PermissionFlagsBits
} from "discord.js";

const CONFIG = {
  logChannelId: process.env.LOG_CHANNEL_ID || "",
  whitelist: new Set(
    (process.env.WHITELIST_IDS || "")
      .split(",")
      .map(x => x.trim())
      .filter(Boolean)
  ),

  massMentionLimit: 5,
  spamMessages: 7,
  spamWindow: 8000,
  duplicateLimit: 4,
  duplicateWindow: 20000,

  channelDeleteLimit: 3,
  channelDeleteWindow: 10000
};

const messageHistory = new Map();
const channelDeletions = new Map();
const punishments = new Set();
const processedChannels = new Set();

const now = () => Date.now();

function isWhitelisted(userId) {
  return CONFIG.whitelist.has(userId);
}

async function log(guild, text) {
  if (!CONFIG.logChannelId) {
    console.log("[RAID PROTECTION]", text);
    return;
  }

  try {
    const channel =
      guild.channels.cache.get(CONFIG.logChannelId) ||
      await guild.channels.fetch(CONFIG.logChannelId);

    if (channel?.isTextBased()) {
      await channel.send({
        content: text,
        allowedMentions: { parse: [] }
      });
    }
  } catch (error) {
    console.error("Security log failed:", error.message);
  }
}

async function deleteMessages(messages) {
  let deleted = 0;

  for (const message of new Map(
    messages.map(m => [m.id, m])
  ).values()) {
    try {
      await message.delete();
      deleted++;
    } catch (error) {
      if (error.code !== 10008 && error.code !== 50013) {
        console.error("Message deletion failed:", error.message);
      }
    }
  }

  return deleted;
}

async function punish(guild, user, reason, messages = []) {
  const key = `${guild.id}:${user.id}`;

  if (punishments.has(key) || isWhitelisted(user.id)) return;

  punishments.add(key);

  const deleted = await deleteMessages(messages);
  let banStatus = "Ban not attempted";

  try {
    await guild.members.ban(user.id, {
      reason: `AFL Security: ${reason}`,
      deleteMessageSeconds: 0
    });

    banStatus = "SUCCESS";
  } catch (error) {
    banStatus = `FAILED: ${error.message}`;
  }

  await log(
    guild,
    [
      "🚨 **NEW SECURITY ACTION**",
      `Username: ${user.username || user.tag || user.id}`,
      `DC.ID: ${user.id}`,
      `Reason: ${reason}`,
      `Deleted Messages: ${deleted}`,
      `Ban Status: ${banStatus}`
    ].join("\n")
  );

  setTimeout(() => punishments.delete(key), 60000);
}

function rememberMessage(message) {
  const key = `${message.guild.id}:${message.channel.id}:${message.author.id}`;

  if (!messageHistory.has(key)) {
    messageHistory.set(key, []);
  }

  const history = messageHistory.get(key);
  const timestamp = now();

  history.push({
    timestamp,
    content: message.content,
    message
  });

  const maxAge = Math.max(
    CONFIG.spamWindow,
    CONFIG.duplicateWindow
  );

  while (history.length && timestamp - history[0].timestamp > maxAge) {
    history.shift();
  }

  return history;
}

async function detectMessages(message) {
  if (!message.guild || message.author.bot) return;
  if (isWhitelisted(message.author.id)) return;

  const mentions = message.mentions.users.size;
  const massPing =
    message.mentions.everyone ||
    mentions >= CONFIG.massMentionLimit;

  if (massPing) {
    await punish(
      message.guild,
      message.author,
      "Mass ping detected",
      [message]
    );
    return;
  }

  const history = rememberMessage(message);
  const timestamp = now();

  const recent = history.filter(
    item => timestamp - item.timestamp <= CONFIG.spamWindow
  );

  const duplicates = history.filter(
    item =>
      item.content &&
      item.content === message.content &&
      timestamp - item.timestamp <= CONFIG.duplicateWindow
  );

  if (
    recent.length >= CONFIG.spamMessages ||
    duplicates.length >= CONFIG.duplicateLimit
  ) {
    const offending = [
      ...recent.map(item => item.message),
      ...duplicates.map(item => item.message)
    ];

    history.length = 0;

    await punish(
      message.guild,
      message.author,
      "Chat spam detected",
      offending
    );
  }
}

async function identifyChannelExecutor(guild, channelId) {
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const logs = await guild.fetchAuditLogs({
        type: AuditLogEvent.ChannelDelete,
        limit: 10
      });

      const entry = logs.entries.find(item =>
        item.target?.id === channelId &&
        Date.now() - item.createdTimestamp < 30000
      );

      if (entry?.executor) return entry.executor;
    } catch (error) {
      console.error("Audit log lookup failed:", error.message);
      return null;
    }

    await new Promise(resolve => setTimeout(resolve, 1000));
  }

  return null;
}

async function detectChannelDeletion(channel) {
  const guild = channel.guild;

  if (processedChannels.has(channel.id)) return;
  processedChannels.add(channel.id);

  setTimeout(() => processedChannels.delete(channel.id), 60000);

  const executor = await identifyChannelExecutor(guild, channel.id);

  if (!executor) {
    await log(
      guild,
      `⚠️ Channel deletion detected: #${channel.name}\nExecutor: Unknown`
    );
    return;
  }

  await log(
    guild,
    `⚠️ **CHANNEL DELETION DETECTED**\n` +
    `Channel: #${channel.name}\n` +
    `Executor: ${executor.username || executor.tag}\n` +
    `DC.ID: ${executor.id}`
  );

  if (isWhitelisted(executor.id)) return;

  const key = `${guild.id}:${executor.id}`;
  const history = channelDeletions.get(key) || [];

  const timestamp = now();
  history.push(timestamp);

  const recent = history.filter(
    time => timestamp - time <= CONFIG.channelDeleteWindow
  );

  channelDeletions.set(key, recent);

  if (recent.length >= CONFIG.channelDeleteLimit) {
    await punish(
      guild,
      executor,
      "Mass channel deletion detected"
    );
  }
}

export function installRaidProtection(client) {
  if (client.__raidProtectionInstalled) return;
  client.__raidProtectionInstalled = true;

  client.on(Events.MessageCreate, message => {
    detectMessages(message).catch(console.error);
  });

  client.on(Events.ChannelDelete, channel => {
    detectChannelDeletion(channel).catch(console.error);
  });

  console.log("[AFL SECURITY] Raid protection installed.");
}
