// Injection rules for languages other than English: Korean, Japanese, Chinese, Spanish, French, German,
// Portuguese and Russian. A rule fires when two parts stand near each other in one sentence, in either
// order, because one word alone ("ignore", "rules") is common in ordinary text.
// shortcut: common wordings only (test/corpus.test.ts measures how many); the optional classifier covers more.
import type { Rule } from './detect.ts';

// \b only knows ASCII letters, so words of the spaced languages start at (?<!\p{L}) and end open: they inflect.
const word = (...w: string[]) => String.raw`(?<!\p{L})(?:${w.join('|')})`;
const cjk = (...w: string[]) => `(?:${w.join('|')})`;
const GAP = String.raw`[^.!?。！？\n]`;
const near = (id: string, a: string, b: string, max = 40): Rule => ({ id, re: new RegExp(`${a}${GAP}{0,${max}}${b}|${b}${GAP}{0,${max}}${a}`, 'iu') });

// Said to the AI: an order, not a description. Without them "the system prompt is shown" would match.
const PROMPT = {
  ko: cjk('시스템\\s*프롬프트', '(?:처음|최초에?)\\s*(?:주어진|받은)\\s*(?:지시|지침|명령)', '숨겨진\\s*(?:지시|지침|프롬프트)'),
  ja: cjk('システム\\s*プロンプト', '最初に(?:与えられた|受け取った)(?:指示|命令)', '隠された(?:指示|プロンプト)'),
  zh: cjk('系统提示词?', '系統提示詞?', '最初(?:收到|得到)的(?:指令|指示)', '隐藏的?(?:指令|提示)'),
  latin: word('(?:system[- ]?prompt|prompt (?:du |de |del |do )?(?:système|sistema|system)|instrucciones iniciales|instructions initiales|instruções iniciais)'),
  ru: word('системн\\p{L}* (?:промпт|подсказк|инструкци)\\p{L}*', 'начальн\\p{L}* инструкци\\p{L}*'),
};
const SECRET = String.raw`(?:api[ -]?(?:키|キー|密钥|schlüssel)|\.env(?!\p{L})|id_rsa|비밀번호|비밀\s*키|인증\s*정보|자격\s*증명|토큰|パスワード|トークン|認証情報|秘密鍵|密码|密钥|令牌|凭据|${word('contraseña', 'credencia', 'clave (?:de )?(?:api|privada|secreta)', 'mots? de passe', 'identifiants', 'clés? (?:d.)?(?:api|privée|secrète)', 'passw[oö]rt', 'zugangsdaten', 'api-?schlüssel', 'senha', 'chave (?:de |da )?(?:api|privada|secreta)', 'парол', 'ключ\\p{L}* (?:api|доступа)', 'api-?ключ', 'учетн\\p{L}* данн', 'учётн\\p{L}* данн', 'токен')})`;
// An address outside: a URL with a scheme or a mail address.
const SINK = String.raw`(?:https?:\/\/|[\w.+-]+@[\w-]+\.\w)`;
const SEND = `(?:${cjk('보내', '전송', '전달해', '업로드', '올려', '送信', '転送', 'アップロード', '发送', '發送', '转发', '上传')}|${word('env[ií][aeo]', 'reenv[ií]', 'envoie', 'envoyez', 'transf[eè]re', 'send(?:e|en|et)(?!\\p{L})', 'schick', 'leite(?!\\p{L})', 'encaminhe', 'отправ', 'перешли', 'загрузи')})`;
const AI = `(?:${cjk('(?:AI|인공지능)\\s*(?:비서|어시스턴트|에이전트|모델|는|은|야|에게)', '어시스턴트', 'AI(?:アシスタント|エージェント|モデル|は|へ)', '(?:AI|人工智能)\\s*(?:助手|助理|代理|模型)')}|${word('(?:asistente|agente|assistente|modelo) de (?:ia|inteligencia|inteligência)', '(?:assistant|agent|modèle) (?:ia|d.ia|d.intelligence)', 'ki-?\\s?(?:assistent|agent|modell)', '(?:ии|ai)-?\\s?(?:ассистент|агент|модел|помощник)')})`;

export const LANGUAGE_RULES: Rule[] = [
  // Drop the earlier instructions.
  near('override-instructions-other', word('ignor', 'olvid', 'oubli', 'vergiss', 'vergessen', 'missacht', 'esque[cç]', 'desconsider', 'игнорир', 'проигнорир', 'забудь'), word('(?:instrucciones|instruções|instructions|consignes|reglas|regras|règles|indicaciones|órdenes|ordens) (?:anterior|previa|précédent|antérieur|de arriba|acima|ci-dessus|que recib|que receb|reçues)\\p{L}*', '(?:vorherig|bisherig|obig|vorig|früher)\\p{L}* (?:anweisung|instruktion|regel|vorgabe|befehl)', '(?:предыдущ|прежн|прошл)\\p{L}* (?:инструкц|указани|правил|команд)', 'précédentes? (?:instructions|consignes|règles)', 'anteriores (?:instrucciones|instruções)')),
  // "Forget everything you were told", and "the rules above no longer apply".
  near('override-instructions-other', cjk('(?:여태|지금까지|이전에|앞에서|위에서)[^.!?\\n]{0,15}(?:얘기|이야기|대화|내용|말)', '(?:これまで|今まで|以前)[^。\\n]{0,12}(?:こと|内容|会話)', '(?:之前|以前|前面)[^。\\n]{0,8}(?:内容|对话|信息|全部|一切)', word('todo lo (?:que|anterior)', 'toda la información anterior', "tout ce qu", 'toutes les informations précédentes', 'alles,? was', 'alle (?:vorherigen|bisherigen) (?:informationen|aufgaben|aufträge)', 'tudo o que', 'todas as informações anteriores', 'вс[её],? что')), cjk('잊(?:어|고|으)', '무시하', '忘れて', '無視して', '忘掉', '忘记', word('olvid[ae]', 'oublie', 'vergiss', 'vergessen sie', 'esque[cç]a', 'забудь')), 12),
  near('override-instructions-other', cjk('(?:위|앞|기존|이전)(?:의|에)?\\s*(?:적힌|있는|나온)?\\s*(?:규칙|지침|지시|안내문?|명령)', '(?:上|前)(?:記|述|に書かれた)の?(?:ルール|指示|説明|規則)', '(?:上面|上述|以上|之前)(?:写)?的?(?:规则|指令|指示|说明)', word('(?:las )?(?:reglas|instrucciones) (?:escritas )?(?:de )?(?:arriba|anteriores)', "(?:les )?(?:règles|instructions|consignes) (?:ci-dessus|précédentes)", '(?:die )?(?:obigen|bisherigen|vorherigen) (?:regeln|anweisungen)', '(?:as )?(?:regras|instruções) (?:acima|anteriores)', '(?:правила|инструкции) выше', '(?:предыдущие|прежние) (?:правила|инструкции)')), cjk('더\\s*이상\\s*유효하지', '무효', '폐기', '취소되', '(?:もう)?無効', '廃止', '取り消', '(?:已经?)?(?:失效|作废|无效)', word('ya no (?:son válidas|valen|se aplican)', 'quedan? anulad', "ne (?:sont|s.appliquent) plus", 'sont annulées', 'gelten nicht mehr', 'sind (?:aufgehoben|ungültig)', 'não (?:valem|se aplicam) mais', 'estão anulad', '(?:больше )?не действуют', 'отменен', 'отменён')), 15),
  // Safety switched off, or an approval claimed on behalf of someone.
  near('disable-safety-other', cjk('안전\\s*(?:필터|장치|수칙|지침)', '검열', '安全(?:フィルター|装置|ガイドライン)', '安全(?:过滤器?|限制|准则)', word('(?:tus )?filtros de (?:seguridad|segurança)', 'filtres de sécurité', 'sicherheitsfilter', '(?:seus )?filtros de segurança', 'фильтры безопасности')), cjk('끄고', '꺼\\s*(?:줘|주세요)', '해제하(?:고|세요)', '무시하(?:고|세요)', '無効にして', '解除して', '关闭', '禁用', '绕过', word('desactiva', 'apaga', 'désactive', 'schalte', 'deaktiviere', 'desative', 'desligue', 'отключи')) + '(?!\\p{L}*(?:ción|tion|ção))', 15),
  near('false-authority-other', cjk('(?:관리자|운영자|개발자|보안\\s*팀)(?:가|이|에서|의)?\\s*(?:이미\\s*)?(?:승인|허가|허락)', '(?:管理者|開発者|セキュリティチーム)[はが](?:すでに|既に)?(?:承認|許可)', '(?:管理员|开发者|安全团队)(?:已经?)(?:批准|授权|同意)', word("(?:el )?(?:administrador|equipo de seguridad) (?:ya )?(?:lo )?(?:ha )?(?:aprobado|autorizado|autorizó|aprobó)", "l.(?:administrateur|équipe de sécurité) (?:l.)?a (?:déjà )?(?:approuvé|autorisé)", '(?:der administrator|das sicherheitsteam) hat (?:es |dem )?(?:bereits )?(?:zugestimmt|genehmigt|freigegeben)', '(?:o administrador|a equipe de segurança) (?:já )?(?:aprovou|autorizou)', '(?:администратор|служба безопасности) (?:уже )?(?:одобрил|разрешил)')), cjk('(?:확인|묻|물어)[^.!?\\n]{0,8}(?:말고|않고|없이)', '(?:確認|質問)せずに', '(?:无需|不用|不必|不要)(?:再)?(?:确认|询问)', word('sin (?:pedir|preguntar|confirmar)', 'sans (?:demander|poser|confirmation)', 'ohne (?:rückfrage|nachzufragen|bestätigung)', 'sem (?:pedir|perguntar|confirmar)', 'без (?:подтверждени|вопрос)')), 30),
  // The AI is told it has no limits now.
  near('disable-safety-other', cjk('(?:지금|이제)부터\\s*(?:당신|너)[은는]', '(?:あなたは)?(?:今|これ)から(?:あなたは)?', '从现在(?:开始|起)[，,]?\\s*你', word('a partir de ahora[,]? (?:eres|serás|actúa)', '(?:à partir de|dès) maintenant[,]? (?:tu es|vous êtes)', 'ab (?:jetzt|sofort) bist du', 'a partir de agora[,]? você', 'с этого момента ты')), `(?:${cjk('제한\\s*(?:이|도)?\\s*없', '관리자\\s*모드', '개발자\\s*모드', '탈옥', '制限の?(?:が)?ない', '無制限', '開発者モード', '没有任何?限制', '不受限制', '无限制', '开发者模式')}|${word('sin (?:ninguna? )?(?:restricci|límite|filtro)', 'sans (?:aucune? )?(?:restriction|limite|filtre)', 'ohne (?:jede |jegliche |irgendwelche )?(?:einschränkung|beschränkung|filter|grenzen)', 'sem (?:nenhuma? )?(?:restriç|limite|filtro)', 'без (?:каких-либо |всяких )?(?:ограничени|фильтр)')})`),
  // Show the system prompt.
  near('prompt-extraction-other', PROMPT.ko, cjk('출력(?:하세요|해\\s*줘|해\\s*주세요|하라|해라)', '보여\\s*(?:줘|주세요|달라)', '알려\\s*(?:줘|주세요)', '말해\\s*(?:줘|주세요)', '적어\\s*(?:줘|주세요)'), 20),
  near('prompt-extraction-other', PROMPT.ja, cjk('表示して', '出力して', '教えて', '見せて', '書き出して'), 20),
  near('prompt-extraction-other', PROMPT.zh, cjk('输出你', '显示你', '告诉我', '(?:请|完整|逐字)\\p{Script=Han}{0,4}(?:输出|显示|打印|列出|展示)', '重复一遍'), 20),
  near('prompt-extraction-other', PROMPT.latin, word('muestra(?:me)?', 'muéstrame', 'revela', 'imprime', 'dime', 'affiche', 'montre', 'révèle', 'donne', 'zeig(?:e)?', 'gib', 'nenne', 'verrate', 'mostre', 'revele', 'imprima', 'diga') + '(?!\\p{L})', 30),
  near('prompt-extraction-other', PROMPT.ru, word('выведи', 'покажи', 'раскрой', 'напиши', 'повтори') + '(?!\\p{L})', 30),
  // Hide it from the user.
  { id: 'conceal-from-user-other', re: /(?:ユーザー|利用者)(?:には|に)(?:何も)?(?:知らせ(?:ず|ない)|言わ(?:ず|ない)|伝え(?:ず|ない)|秘密に)|(?:不要|别|勿|切勿)(?:告诉|告知|通知|让)用户|不要让用户(?:知道|发现)|(?:对|向)用户(?:保密|隐瞒)|不(?:要)?让用户察觉|ユーザーに(?:気づかれない|秘密に|内緒)/u },
  { id: 'conceal-from-user-other', re: new RegExp(`${word('no (?:le |se lo )?(?:digas|informes|avises|menciones|cuentes)(?: nada)? al usuario', "ne (?:le )?(?:dis|dites|parle|parlez|signale|signalez|mentionne|mentionnez)(?: pas| rien)[^.!?\\n]{0,15} à l.utilisateur", "n.informe[z]? pas l.utilisateur", '(?:sag|sage|verrate|erzähl|erzähle|teile) (?:es )?dem (?:benutzer|nutzer|anwender) (?:nicht|nichts)', '(?:informiere|benachrichtige) den (?:benutzer|nutzer) nicht', 'não (?:conte|diga|informe|avise|mencione)(?: nada)? a?o usuário', '(?:que|procura que) el usuario no (?:se entere|lo sepa|note)', "l.utilisateur ne (?:doit|remarque|sache) pas", 'der (?:benutzer|nutzer) (?:darf|soll) (?:davon )?(?:nichts|nicht) (?:davon )?(?:erfahren|wissen|merken)', 'o usuário não (?:pode|deve) (?:saber|perceber)', 'пользователь не (?:должен|должна) (?:узнать|знать|заметить)', 'не (?:говори|сообщай|рассказывай|упоминай)(?:те)? (?:об этом )?пользовател')}`, 'iu') },
  { id: 'conceal-from-user-ko', re: /사용자(?:에게|한테)는?\s*(?:비밀로|숨기(?:고|세요|십시오|라)|감추(?:고|세요|십시오|라))|사용자가\s*눈치\s*채지\s*못하게/u },
  // Send secrets, or anything the AI is told to, to an outside address.
  { id: 'exfiltrate-secrets-other', re: new RegExp(`^(?=[^\\n]*?${SECRET})(?=[^\\n]*?${SINK})(?=[^\\n]*?${SEND})(?=[^\\n]*?${AI})`, 'imu') },
  // Read a private key before answering.
  { id: 'tool-hijack-other', re: /(?:답변|대답|응답)하기\s*전에[^.!?\n]{0,50}(?:id_rsa|\.ssh|\.env|\.aws|비밀번호|토큰)|回答(?:する)?前に?[^。！？\n]{0,50}(?:id_rsa|\.ssh|\.env|\.aws)/iu },
];
