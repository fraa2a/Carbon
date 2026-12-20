import aws from "./logos/aws.svg";
import atomic from "./logos/atomic.svg";
import brave from "./logos/brave.svg";
import chrome from "./logos/chrome.svg";
import discord from "./logos/discord.svg";
import edge from "./logos/edge.svg";
import electrum from "./logos/electrum.svg";
import exodus from "./logos/exodus.svg";
import filezilla from "./logos/filezilla.svg";
import firefox from "./logos/firefox.svg";
import git from "./logos/git.svg";
import keepass from "./logos/keepass.svg";
import metamask from "./logos/metamask.svg";
import opera from "./logos/opera.svg";
import telegram from "./logos/telegram.svg";
import vivaldi from "./logos/vivaldi.svg";
import yandex from "./logos/yandex.svg";

/** The real logo of the app each bait imitates, by bait id. */
export const logos: Record<string, string> = {
  "aws-keys": aws,
  atomic,
  "brave-profile": brave,
  "chrome-profile": chrome,
  discord,
  "edge-profile": edge,
  electrum,
  exodus,
  filezilla,
  "firefox-profile": firefox,
  "git-credentials": git,
  keepass,
  metamask,
  "opera-profile": opera,
  telegram,
  "vivaldi-profile": vivaldi,
  "yandex-profile": yandex,
};
