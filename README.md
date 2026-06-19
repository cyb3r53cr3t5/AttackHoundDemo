## AttackHound Demo
Для выступления "Автоматизируй Это!" на конференции "StandoffTalks 2026" я подготовил демо версию утилиты AttackHound. Данная версия содержит пример как генерировать команды из ребер BloodHound для сценария ниже. 

![KillChain](imgs/KillChain.png)

Тем не менее если запустить ее на другом сценарии, где будут присутствовать ребра, указанные в скрипте, он так же сгенерируют для них последовательность команд. 

Для использования необходимо в функции `Invoke-BloodHoundQuery` установить свой пароль для базы neo4j.

Так же для корректной работы, нужно добавить своей первоначальной учетной записи свойство `initial`:

```Cypher
MATCH (u:User {name:"PENTESTER@DOMAIN"}) SET u.initial = TRUE

```

## Пример использование
```powershell
Invoke-AttackHound -$startPathNode 'PENTESTER@DOMAIN.LOCAL' -endPathNode 'DOMAIN ADMINS@DOMAIN.LOCAL'
```

В результате выполнения мы получим следующую последовательность команд для powershell, которая приведет к получению привилегий доменного администратора.

![Commands](imgs/Commands.png)