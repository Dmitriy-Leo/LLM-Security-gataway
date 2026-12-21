import streamlit as st

st.set_page_config(
    page_title="VEIL",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.sidebar.title("VEIL")
st.sidebar.caption("Protect the data. Preserve the meaning.")

page = st.sidebar.radio( "Навигация",
        ["Главная","Чат", "Статистика", "Безопасность"], key ="page")
def open_chat():
    st.session_state["page"] = "Чат"
def show_home():
    st.title("VEIL")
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
        type = "primary",
        on_click = open_chat
    )
def clear_chat():
    st.session_state["messages"] = []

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
                    st.write(message["content"])

    # Настройки
    with col2:
        st.markdown("**Настройки**")

        selected_model = st.selectbox(
            "Языковая модель",
            ["Модель 1", "Модель 2"]
        )

        st.button(
            "Новый диалог",
            on_click=clear_chat,
            icon=":material/add:"
        )

    # Ввод сообщения и прикрепление файлов
    prompt = st.chat_input(
        "Введите сообщение...",
        accept_file=True,
        file_type=[
            "pdf", "docx", "xlsx", "csv",
            "txt", "png", "jpg", "jpeg"
        ]
    )

    # Обработка сообщения
    if prompt:
        text = prompt.text
        files = prompt.files

        display_text = text

        if files:
            display_text += f"\n\n📎 {files[0].name}"

        st.session_state["messages"].append({
            "role": "user",
            "content": display_text
        })

        with chat_history:
            with st.chat_message("user"):
                st.write(display_text)

            with st.chat_message("assistant"):
                st.write("Запрос получен")

        st.session_state["messages"].append({
            "role": "assistant",
            "content": "Запрос получен"
        })

def show_statistics():
    st.title("Статистика")

def show_security():
    st.title("Безопасность")


if page == "Главная":
    show_home()
elif page == "Чат":
    show_chat()
elif page == "Статистика":
    show_statistics()
elif page == "Безопасность":
    show_security()