from pathlib import Path

import streamlit as st
import httpx
from database import init_db, get_models, get_users, DB_PATH, get_requests, get_security_events, get_security_rule
import pandas as pd
import plotly.express as px
from database import (
    get_masking_settings,
    update_masking_setting,
    update_masking_category,
    get_security_rule,
    update_security_rule,
    get_models,
    update_model_status,
    register_user,
    login_user,
    get_user_by_session,
    revoke_session,
    create_user_connection,
    get_user_connections,
    update_user_connection
)

from stats import (
    get_system_stats,
    get_stats_by_user,
    get_model_distribution,
    get_request_by_date
)


VEIL_LOGO = Path(__file__).resolve().parent / "assets" / "veil-logo.png"

st.set_page_config(
    page_title="VEIL",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

init_db()


def show_auth_page():
    st.image(VEIL_LOGO, width=320)
    st.caption("Безопасное взаимодействие с искусственным интеллектом")

    login_tab, register_tab = st.tabs([
        "Вход",
        "Регистрация"
    ])

    with login_tab:
        with st.form("login_form", clear_on_submit=True):
            username = st.text_input("Логин")
            password = st.text_input("Пароль", type="password")

            submitted = st.form_submit_button("Войти")

            if submitted:
                token = login_user(username, password)

                if token is None:
                    st.error("Неверный логин или пароль")
                else:
                    st.session_state["session_token"] = token
                    st.rerun()

    with register_tab:
        with st.form("register_form", clear_on_submit=True):
            username = st.text_input("Имя пользователя")
            password = st.text_input("Пароль", type="password")
            confirm_password = st.text_input(
                "Повторите пароль",
                type="password"
            )

            submitted = st.form_submit_button("Зарегистрироваться")

            if submitted:
                if password != confirm_password:
                    st.error("Пароли не совпадают")
                else:
                    try:
                        register_user(username, password)
                        st.success("Регистрация успешна. Теперь войдите в аккаунт.")
                    except ValueError as error:
                        st.error(str(error))



session_token = st.session_state.get("session_token")

current_user = get_user_by_session(session_token)

if current_user is None:
    if session_token is not None:
        st.session_state.clear()

    show_auth_page()
    st.stop()


st.sidebar.image(VEIL_LOGO, width=200)

st.sidebar.caption("Protect the data. Preserve the meaning.")
pages = [
    "Главная",
    "Мои модели",
    "Чат",
    "Статистика"
]

if current_user["role"] == "admin":
    pages.append("Безопасность")

page = st.sidebar.radio(
    "Навигация",
    pages,
    key="page"
)


def open_chat():
    st.session_state["page"] = "Чат"


def show_home():
    st.image(VEIL_LOGO, width=320)
    st.caption("Безопасное взаимодействие с искусственным интеллектом")

    col1, col2, col3 = st.columns(3)
    st.divider()

    with col1:
        with st.container(border=True, height=180):
            st.markdown(":material/lock: Защита данных")
            st.write("Маскирование персональных данных.")

    with col2:
        with st.container(border=True, height=180):
            st.markdown(":material/shield: Безопасность")
            st.write("Проверка запросов и ответов нейросетей.")

    with col3:
        with st.container(border=True, height=180):
            st.markdown(":material/monitoring: Аналитика")
            st.write("Мониторинг активности и событий безопасности.")

    st.button(
        "Начать диалог",
        type="primary",
        on_click=open_chat
    )


def clear_chat():
    st.session_state["messages"] = []


def send_chat_request(connection_id, text, file=None):
    session_token = st.session_state.get("session_token")

    headers = {
        "Authorization": f"Bearer {session_token}"
    }

    payload = {
        "connection_id": connection_id,
        "prompt": text
    }

    with httpx.Client(timeout=90, trust_env=False) as client:
        if file is None:
            response = client.post(
                "http://127.0.0.1:8000/v1/chat",
                json=payload,
                headers=headers
            )

        else:
            response = client.post(
                "http://127.0.0.1:8000/v1/chat/file",
                data=payload,
                headers=headers,
                files={
                    "file": (
                        file.name,
                        file.getvalue(),
                        file.type or "application/octet-stream"
                    )
                }
            )

        response.raise_for_status()

        return response.json()


def show_masking_preview(masked_text, masked_count):
    if masked_text is None:
        return

    with st.expander(
        f"Результат маскирования — замен: {masked_count}",
        expanded=masked_count > 0
    ):
        st.caption("Текст запроса, отправленного в LLM")

        st.text(masked_text)


def show_chat():
    if "messages" not in st.session_state:
        st.session_state["messages"] = []

    st.title("Чат")

    col1, col2 = st.columns([3, 1])

    # История диалога
    with col1:
        chat_history = st.container(height=500, border=True)

        with chat_history:
            for message in st.session_state["messages"]:
                with st.chat_message(message["role"]):

                    if message.get("kind") == "blocked":
                        st.warning(message["content"])

                    elif message.get("kind") == "error":
                        st.error(message["content"])

                    else:
                        st.write(message["content"])
                    show_masking_preview(
                        message.get("masked_text"),
                        message.get("masked_count", 0)
                    )
                    if message.get("latency_ms") is not None:
                        st.caption(
                            f"Задержка: {message['latency_ms']:.1f} мс"
                        )

    #Настройки
    with col2:
        st.markdown("**Настройки**")
        connections = get_user_connections(
            current_user["user_id"]
        )
        available_connections = {}
        for connection in connections:
            if connection["enabled"] and connection["model_enabled"]:
                available_connections[connection["connection_id"]] = connection
        selected_connection_id = st.selectbox(
            "Языковая модель",
            options=list(available_connections.keys()),
            format_func=lambda connection_id: (
                available_connections[connection_id]["connection_name"]
            ),
            disabled=not available_connections
        )
        if not available_connections:
            st.warning(
                "Добавьте доступное подключение в разделе «Мои модели»"
            )
        st.button(
            "Новый диалог",
            on_click=clear_chat,
            icon=":material/add:"
        )
    #Ввод сообщения и прикрепление файлов
    prompt = st.chat_input(
        "Введите сообщение...",
        accept_file=True,
        file_type=[
            "pdf", "docx", "xlsx", "csv",
            "txt", "png", "jpg", "jpeg"
        ],
        disabled=selected_connection_id is None
    )
    # Отправка запроса
    if prompt:
        text = prompt.text.strip()
        files = prompt.files
        if not text:
            st.warning(
                "Введите текст запроса, даже если прикрепили файл."
            )
            return
        file = None
        if files:
            file = files[0]

            if file.size > 10 * 1024 * 1024:
                st.warning(
                    "Размер файла не должен превышать 10 МБ."
                )
                return

        display_text = text

        if file is not None:
            display_text += f"\n\n📎 {file.name}"

        st.session_state["messages"].append({
            "role": "user",
            "content": display_text
        })

        kind = "error"
        latency = None
        masked_text = None
        masked_count = 0
        with chat_history:

            with st.chat_message("user"):
                st.write(display_text)

            with st.chat_message("assistant"):
                try:
                    with st.spinner("Обработка запроса шлюзом VEIL..."):
                        result = send_chat_request(
                            selected_connection_id,
                            text,
                            file
                        )

                    answer = result["answer"]
                    latency = float(result["latency_ms"])
                    masked_text = result.get("masked_text")
                    masked_count = result.get("masked_count", 0)
                    if (
                        not isinstance(answer, str)
                        or type(result["blocked"]) is not bool
                    ):
                        raise ValueError("Invalid response")

                    if result["blocked"]:
                        kind = "blocked"
                        st.warning(answer)

                    else:
                        kind = "success"
                        st.write(answer)

                    show_masking_preview(masked_text, masked_count)
                    st.caption(f"Задержка: {latency:.1f} мс")

                except httpx.TimeoutException:
                    answer = "Сервер не ответил вовремя."
                    st.error(answer)


                except httpx.HTTPStatusError as error:

                    code = error.response.status_code

                    if code == 401:

                        answer = "Сессия недействительна. Войдите в аккаунт повторно."


                    elif code == 404:

                        answer = "Выбранное подключение недоступно."


                    else:

                        answer = f"Шлюз вернул ошибку HTTP {code}."

                        try:

                            detail = error.response.json().get("detail")

                            if code == 502 and isinstance(detail, str):
                                answer += f"\n\n{detail}"


                        except (ValueError, AttributeError):

                            pass

                    st.error(answer)

                except httpx.RequestError:
                    answer = "Нет связи с FastAPI. Проверьте запуск сервера."
                    st.error(answer)

                except (KeyError, ValueError, TypeError):
                    answer = "Сервер вернул неожиданный формат ответа."
                    st.error(answer)

        st.session_state["messages"].append({
            "role": "assistant",
            "content": answer,
            "kind": kind,
            "latency_ms": latency if kind != "error" else None,
            "masked_text": masked_text,
            "masked_count": masked_count
        })

def show_metrics(stats):
    col1, col2, col3 = st.columns(3)

    col1.metric("Всего запросов", stats["total_requests"])
    col2.metric("Разрешено", stats["allowed_requests"])
    col3.metric("Заблокировано", stats["blocked_requests"])

    col4, col5, col6 = st.columns(3)

    latency = stats["average_latency_ms"]

    col4.metric(
        "Средняя задержка",
        f"{latency:.2f} мс" if latency is not None else "—"
    )

    col5.metric(
        "События безопасности",
        stats["security_events"]
    )

    col6.metric(
        "События маскирования",
        stats["masked_events"]
    )


def show_charts(stats, user_id=None, key_prefix="system"):

    st.subheader("Активность запросов")

    dates = get_request_by_date(user_id=user_id)

    if dates:
        df = pd.DataFrame(
            dates,
            columns=["Дата", "Запросы"]
        )

        df["Дата"] = pd.to_datetime(df["Дата"])

        fig = px.line(
            df,
            x="Дата",
            y="Запросы",
            markers=True,
            color_discrete_sequence=["#8B5CF6"]
        )

        st.plotly_chart(
            fig,
            width="stretch",
            key=f"{key_prefix}_activity"
        )

    else:
        st.info("Нет данных об активности")

    col1, col2 = st.columns(2)

    # Распределение запросов по статусам
    with col1:
        st.subheader("Статусы запросов")

        if stats["total_requests"] > 0:

            df = pd.DataFrame({
                "Статус": [
                    "Разрешено",
                    "Заблокировано",
                    "Ошибки"
                ],
                "Количество": [
                    stats["allowed_requests"],
                    stats["blocked_requests"],
                    stats["error_requests"]
                ]
            })

            fig = px.pie(
                df,
                names="Статус",
                values="Количество",
                hole=0.45,
                color="Статус",
                color_discrete_map={
                    "Разрешено": "#22C55E",
                    "Заблокировано": "#EF4444",
                    "Ошибки": "#F59E0B"
                }
            )

            st.plotly_chart(
                fig,
                width="stretch",
                key=f"{key_prefix}_statuses"
            )

        else:
            st.info("Нет данных о запросах")

    # Распределение запросов по моделям
    with col2:
        st.subheader("Использование моделей")

        models = get_model_distribution(
            user_id=user_id
        )

        if models:
            df = pd.DataFrame(
                models,
                columns=[
                    "ID",
                    "Модель",
                    "Провайдер",
                    "Запросы"
                ]
            )

            fig = px.bar(
                df,
                x="Модель",
                y="Запросы",
                hover_data=["Провайдер"],
                color_discrete_sequence=["#8B5CF6"]
            )

            st.plotly_chart(
                fig,
                width="stretch",
                key=f"{key_prefix}_models"
            )

        else:
            st.info("Нет данных об использовании моделей")


def show_statistics():
    st.title("Статистика")
    if current_user["role"] != "admin":
        user_id = current_user["user_id"]

        st.subheader("Моя статистика")

        stats = get_stats_by_user(user_id)

        show_metrics(stats)

        st.divider()

        show_charts(
            stats,
            user_id=user_id,
            key_prefix="personal"
        )

        st.divider()

        tab1, tab2 = st.tabs([
            "Мои запросы",
            "События безопасности"
        ])

        with tab1:
            show_request_history()

        with tab2:
            show_security_events()

        return
    tab1, tab2 = st.tabs([
        "Общая статистика",
        "По пользователям"
    ])
    with tab1:
        stats = get_system_stats()
        show_metrics(stats)
        st.divider()
        col1, col2, col3 = st.columns(3)
        col1.metric("Пользователи", stats["total_users"])
        col2.metric("Активные модели", stats["enabled_models"])
        col3.metric("Активные правила", stats["enabled_rules"])
        st.divider()
        show_charts(stats, key_prefix="system")

    with tab2:
        users = get_users()
        user_names = {}
        for user in users:
            user_names[user.id] = (
                f"{user.username} ({user.id})"
            )

        def format_user(user_id):
            return user_names[user_id]

        selected_user = st.selectbox(
            "Выберите пользователя",
            list(user_names.keys()),
            format_func=format_user,
            disabled=not users
        )
        if selected_user is not None:
            stats = get_stats_by_user(selected_user)
            show_metrics(stats)
            st.divider()
            show_charts(
                stats,
                user_id=selected_user,
                key_prefix="user"
            )
        else:
            st.info("В базе данных нет пользователей")



def show_request_history():
    st.subheader("История запросов")

    is_admin = current_user["role"] == "admin"

    if is_admin:
        users = get_users()
        models = get_models(enabled=None)

    else:
        users = get_users(
            user_id=current_user["user_id"]
        )

        personal_requests = get_requests(
            user_id=current_user["user_id"]
        )

        model_ids = {
            request.model_id
            for request in personal_requests
        }

        models = [
            model for model in get_models(enabled=None)
            if model.id in model_ids
        ]

    user_names = {}
    model_names = {}

    for user in users:
        user_names[user.id] = user.username

    for model in models:
        model_names[model.id] = model.name

    col1, col2, col3 = st.columns(3)

    with col1:
        if is_admin:
            selected_user = st.selectbox(
                "Пользователь",
                [None] + list(user_names.keys()),
                format_func=lambda value: user_names.get(
                    value, "Все пользователи"
                ),
                key="history_user"
            )
        else:
            selected_user = current_user["user_id"]
            st.caption("Личная история запросов")

    with col2:
        selected_model = st.selectbox(
            "Языковая модель",
            [None] + list(model_names.keys()),
            format_func=lambda value: model_names.get(
                value, "Все модели"
            ),
            key="history_model"
        )

    with col3:
        selected_status = st.selectbox(
            "Статус",
            [None, "allowed", "blocked", "error"],
            format_func=lambda value: {
                None: "Все статусы",
                "allowed": "Разрешён",
                "blocked": "Заблокирован",
                "error": "Ошибка"
            }[value],
            key="history_status"
        )

    requests = get_requests(
        user_id=selected_user,
        model_id=selected_model,
        status=selected_status
    )

    st.caption(f"Найдено запросов: {len(requests)}")

    if not requests:
        st.info("Запросы не найдены")
        return

    rows = []

    for request in requests:
        rows.append({
            "ID": request.id,
            "Пользователь": user_names.get(request.user_id),
            "Модель": model_names.get(request.model_id),
            "Статус": request.status,
            "Задержка, мс": round(request.latency_ms, 2),
            "Проверка, мс": round(request.security_ms, 2),
            "Время LLM, мс": request.llm_ms,
            "Файл": request.has_file,
            "Дата": request.created_at
        })

    df = pd.DataFrame(rows)

    st.dataframe(
        df,
        width="stretch",
        hide_index=True
    )

def show_security_events():
    st.subheader("События безопасности")

    user_id = (
        None if current_user["role"] == "admin"
        else current_user["user_id"]
    )

    events = get_security_events(user_id=user_id)
    rules = get_security_rule(enabled=None)

    event_types = []
    rule_names = {}

    for event in events:
        if event.event_type not in event_types:
            event_types.append(event.event_type)

    for rule in rules:
        rule_names[rule.id] = rule.name

    action_names = {
        None: "Все действия",
        "blocked": "Блокировка",
        "masked": "Маскирование",
        "detected": "Обнаружение"
    }

    stage_names = {
        None: "Все этапы",
        "request": "Запрос",
        "response": "Ответ"
    }

    def format_event_type(value):
        if value is None:
            return "Все события"
        return value

    def format_action(value):
        return action_names[value]

    def format_stage(value):
        return stage_names[value]

    col1, col2, col3 = st.columns(3)

    with col1:
        selected_type = st.selectbox(
            "Тип события",
            [None] + sorted(event_types),
            format_func=format_event_type,
            key="event_type"
        )

    with col2:
        selected_action = st.selectbox(
            "Действие",
            list(action_names.keys()),
            format_func=format_action,
            key="event_action"
        )

    with col3:
        selected_stage = st.selectbox(
            "Этап проверки",
            list(stage_names.keys()),
            format_func=format_stage,
            key="event_stage"
        )

    events = get_security_events(
        event_type=selected_type,
        action=selected_action,
        stage=selected_stage,
        user_id=user_id
    )

    st.caption(f"Найдено событий: {len(events)}")

    if not events:
        st.info("События безопасности не найдены")
        return

    rows = []

    for event in events:
        rows.append({
            "ID": event.id,
            "ID запроса": event.request_id,
            "Правило": rule_names.get(event.rule_id, "—"),
            "Тип события": event.event_type,
            "Действие": action_names[event.action],
            "Этап": stage_names[event.stage],
            "Дата": event.created_at
        })

    df = pd.DataFrame(rows)

    st.dataframe(
        df,
        width="stretch",
        hide_index=True
    )



def show_security_rules():
    st.subheader("Правила безопасности")

    all_rules = get_security_rule(enabled=None)
    rules = []

    for rule in all_rules:
        if rule.parameters.get("type") != "masking_regex":
            rules.append(rule)

    can_edit = current_user["role"] == "admin"

    if not rules:
        st.info("Правила безопасности отсутствуют")
        return

    can_edit = current_user["role"] == "admin"

    for rule in rules:
        with st.container(border=True):
            col1, col2 = st.columns([3, 1])

            with col1:
                st.markdown(f"**{rule.name}**")
                st.caption(rule.description)

            with col2:
                if rule.enabled:
                    button_label = "Включено"
                    button_type = "primary"
                    button_icon = ":material/check_circle:"
                else:
                    button_label = "Отключено"
                    button_type = "secondary"
                    button_icon = ":material/block:"

                if st.button(
                    button_label,
                    type=button_type,
                    icon=button_icon,
                    width=140,
                    key=f"security_rule_{rule.id}",
                    disabled=not can_edit,
                    help="Нажмите, чтобы изменить состояние правила"
                ):
                    try:
                        if update_security_rule(
                            rule_id=rule.id,
                            enabled=not rule.enabled
                        ):
                            st.rerun()
                        else:
                            st.error("Не удалось изменить правило")

                    except ValueError as error:
                        st.error(str(error))


def show_masking_settings():
    st.subheader("Маскирование ПДн")
    st.caption("Настройки категорий маскирования загружаются сервером при обработке запросов.")

    settings = get_masking_settings()
    can_edit = current_user["role"] == "admin"

    if not settings:
        st.info("Настройки маскирования отсутствуют")
        return

    if not can_edit:
        st.info("Настройки доступны только для просмотра")

    categories = {}

    for setting in settings:
        if setting.category not in categories:
            categories[setting.category] = []

        categories[setting.category].append(setting)

    for category, category_settings in categories.items():

        total = len(category_settings)
        enabled_count = 0

        for setting in category_settings:
            if setting.enabled:
                enabled_count += 1

        if enabled_count == total:
            status = ":green[Включено]"

        elif enabled_count == 0:
            status = ":red[Отключено]"

        else:
            status = ":orange[Частично включено]"

        open_key = f"masking_open_{category}"

        if open_key not in st.session_state:
            st.session_state[open_key] = False

        with st.container(border=True):

            if st.session_state[open_key]:
                arrow = ":material/expand_more:"
            else:
                arrow = ":material/chevron_right:"

            if st.button(
                    f"{category} — {enabled_count}/{total}",
                    icon=arrow,
                    width="stretch",
                    key=f"masking_header_{category}"
            ):
                st.session_state[open_key] = not st.session_state[open_key]
                st.rerun()

            if not st.session_state[open_key]:
                continue

            st.markdown(status)

            col1, col2 = st.columns(2)

            with col1:
                if st.button(
                    "Включить все",
                    type="primary",
                    width=140,
                    key=f"enable_category_{category}",
                    disabled=not can_edit or enabled_count == total
                ):
                    try:
                        if update_masking_category(category, True):
                            st.rerun()
                        else:
                            st.error("Не удалось изменить категорию")

                    except ValueError as error:
                        st.error(str(error))

            with col2:
                if st.button(
                    "Отключить все",
                    type="secondary",
                    width=140,
                    key=f"disable_category_{category}",
                    disabled=not can_edit or enabled_count == 0
                ):
                    try:
                        if update_masking_category(category, False):
                            st.rerun()
                        else:
                            st.error("Не удалось изменить категорию")

                    except ValueError as error:
                        st.error(str(error))

            st.divider()

            for setting in category_settings:

                if setting.country is None:
                    country = "Без привязки к стране"
                else:
                    country = setting.country

                col1, col2 = st.columns([3, 1])

                with col1:
                    st.write(country)
                    st.caption(f"Метод: {setting.method}")

                with col2:
                    if setting.enabled:
                        button_label = "Включено"
                        button_type = "primary"
                        button_icon = ":material/check_circle:"
                    else:
                        button_label = "Отключено"
                        button_type = "secondary"
                        button_icon = ":material/block:"

                    if st.button(
                        button_label,
                        type=button_type,
                        icon=button_icon,
                        width=140,
                        key=f"masking_setting_{setting.id}",
                        disabled=not can_edit
                    ):
                        try:
                            if update_masking_setting(
                                setting_id=setting.id,
                                enabled=not setting.enabled
                            ):
                                st.rerun()
                            else:
                                st.error("Не удалось изменить настройку")

                        except ValueError as error:
                            st.error(str(error))


def show_model_settings():
    st.subheader("Языковые модели")

    models = get_models(enabled=None)
    can_edit = current_user["role"] == "admin"

    total_models = len(models)
    enabled_models = 0

    for model in models:
        if model.enabled:
            enabled_models += 1

    disabled_models = total_models - enabled_models

    col1, col2, col3 = st.columns(3)

    col1.metric("Всего моделей", total_models)
    col2.metric("Доступно", enabled_models)
    col3.metric("Отключено", disabled_models)

    st.divider()

    if not models:
        st.info("Языковые модели отсутствуют")
        return

    if not can_edit:
        st.info("Настройки доступны только для просмотра")

    for model in models:
        with st.container(border=True):
            col1, col2 = st.columns([4, 1])

            with col1:
                st.markdown(
                    f":material/smart_toy: **{model.name.upper()}**"
                )

                st.caption(f"Поставщик: {model.provider}")

                if model.enabled:
                    st.markdown(":green[Доступна пользователям]")
                else:
                    st.markdown(":red[Недоступна пользователям]")

            with col2:
                if model.enabled:
                    button_label = "Включено"
                    button_type = "primary"
                    button_icon = ":material/check_circle:"
                else:
                    button_label = "Отключено"
                    button_type = "secondary"
                    button_icon = ":material/block:"

                if st.button(
                    button_label,
                    type=button_type,
                    icon=button_icon,
                    width=140,
                    key=f"model_status_{model.id}",
                    disabled=not can_edit
                ):
                    try:
                        if update_model_status(
                            model_id=model.id,
                            enabled=not model.enabled
                        ):
                            st.rerun()
                        else:
                            st.error("Не удалось изменить состояние модели")

                    except ValueError as error:
                        st.error(str(error))


def show_security():
    st.title("Безопасность")

    tab1, tab2, tab3, tab4 = st.tabs([
        "История запросов",
        "События безопасности",
        "Политики безопасности",
        "Модели"
    ])

    with tab1:
        show_request_history()

    with tab2:
        show_security_events()

    with tab3:
        col1, col2 = st.columns(2)

        with col1:
            show_security_rules()

        with col2:
            show_masking_settings()

    with tab4:
        show_model_settings()


def show_my_models():
    st.title("Мои модели")

    with st.expander("Добавить подключение"):
        with st.form("add_connection", clear_on_submit=True):

            connection_name = st.text_input(
                "Название подключения"
            )

            provider = st.selectbox(
                "Провайдер",
                ["openrouter", "gigachat"]
            )

            provider_model = st.text_input(
                "Идентификатор модели",
                placeholder="openrouter/free"
            )

            api_key = st.text_input(
                "API-ключ",
                type="password"
            )

            submitted = st.form_submit_button("Добавить")

            if submitted:
                try:
                    create_user_connection(
                        user_id=current_user["user_id"],
                        connection_name=connection_name,
                        provider=provider,
                        provider_model=provider_model,
                        api_key=api_key
                    )

                    st.success("Подключение успешно добавлено")

                except ValueError as error:
                    st.error(str(error))

    st.divider()

    connections = get_user_connections(
        current_user["user_id"]
    )

    if not connections:
        st.info("У вас пока нет подключений")

    for connection in connections:
        with st.container(border=True):

            connection_id = connection["connection_id"]

            st.subheader(connection["connection_name"])

            st.caption(
                f'{connection["provider"]} / '
                f'{connection["provider_model"]}'
            )

            if not connection["model_enabled"]:
                st.error("Модель отключена администратором")

            elif connection["enabled"]:
                st.success("Подключение включено")

            else:
                st.warning("Подключение отключено")

            button_label = (
                "Отключить" if connection["enabled"]
                else "Включить"
            )

            if st.button(
                button_label,
                key=f"toggle_connection_{connection_id}"
            ):
                try:
                    updated = update_user_connection(
                        user_id=current_user["user_id"],
                        connection_id=connection_id,
                        enabled=not connection["enabled"]
                    )

                    if updated:
                        st.rerun()
                    else:
                        st.error("Подключение не найдено")

                except ValueError as error:
                    st.error(str(error))

            with st.expander("Редактировать"):
                with st.form(
                    f"edit_connection_{connection_id}",
                    clear_on_submit=True
                ):

                    new_name = st.text_input(
                        "Название подключения",
                        value=connection["connection_name"],
                        key=f"edit_name_{connection_id}"
                    )

                    new_api_key = st.text_input(
                        "Новый API-ключ",
                        type="password",
                        placeholder="Оставьте пустым, чтобы не менять ключ",
                        help="Для OpenRouter — API Key. Для GigaChat — Authorization Key.",
                        key=f"edit_key_{connection_id}"
                    )

                    submitted = st.form_submit_button("Сохранить")

                    if submitted:
                        try:
                            updated = update_user_connection(
                                user_id=current_user["user_id"],
                                connection_id=connection_id,
                                connection_name=new_name,
                                api_key=new_api_key
                                if new_api_key.strip() else None
                            )

                            if updated:
                                st.rerun()
                            else:
                                st.error("Подключение не найдено")

                        except ValueError as error:
                            st.error(str(error))


if page == "Главная":
    show_home()

elif page == "Мои модели":
    show_my_models()

elif page == "Чат":
    show_chat()

elif page == "Статистика":
    show_statistics()

elif page == "Безопасность" and current_user["role"] == "admin":
    show_security()
